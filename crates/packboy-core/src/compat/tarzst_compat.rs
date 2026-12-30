use crate::error::{PackboyError, Result};
use crate::format::spec::{CompressionSummary, EntryKind, FileEntry};
use crate::format::writer::sanitize_rel_path;
use crate::profile::{CompressOptions, Profile};
use crate::progress::{CancelToken, ProgressReporter, ProgressSnapshot, Stage};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::time::Instant;
use walkdir::WalkDir;

pub fn compress_tar_zst(
    inputs: &[PathBuf],
    output_path: &Path,
    options: &CompressOptions,
    reporter: &ProgressReporter,
    cancel: &CancelToken,
) -> Result<CompressionSummary> {
    let started = Instant::now();
    let level = match options.profile {
        Profile::Fast => 3,
        Profile::Balanced => 12,
        Profile::High => 17,
        Profile::Ultra => 19,
    };

    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let total_bytes = compute_total_bytes(inputs);
    let mut tmp = output_path.as_os_str().to_os_string();
    tmp.push(".part");
    let tmp_path = PathBuf::from(tmp);

    let file = File::create(&tmp_path)?;
    let mut encoder = zstd::stream::write::Encoder::new(BufWriter::new(file), level)?;
    let _ = encoder.long_distance_matching(true);

    let mut builder = tar::Builder::new(encoder);
    let mut processed = 0u64;
    let mut file_count = 0usize;

    let res: Result<()> = (|| {
        for input in inputs {
            let root_name = input
                .file_name()
                .ok_or_else(|| PackboyError::InvalidPath(input.clone()))?;
            if input.is_file() {
                if cancel.is_cancelled() {
                    return Err(PackboyError::Cancelled);
                }
                let rel = sanitize_rel_path(Path::new(root_name))?;
                let sz = fs::metadata(input)?.len();
                builder.append_path_with_name(input, &rel)?;
                processed += sz;
                file_count += 1;
                reporter.emit(ProgressSnapshot {
                    stage: Stage::Compressing,
                    current_item: rel,
                    bytes_processed: processed,
                    bytes_total: total_bytes,
                    bytes_written: 0,
                    dedup_saved_bytes: 0,
                    active_engine: format!("Zstd-{level} (tar.zst)"),
                    chunks_total: 0,
                    chunks_unique: 0,
                    throughput_bps: 0.0,
                    elapsed_ms: 0,
                });
            } else if input.is_dir() {
                for entry_res in WalkDir::new(input) {
                    if cancel.is_cancelled() {
                        return Err(PackboyError::Cancelled);
                    }
                    let entry = entry_res.map_err(|e| {
                        PackboyError::Io(std::io::Error::new(
                            std::io::ErrorKind::Other,
                            e.to_string(),
                        ))
                    })?;
                    let path = entry.path();
                    let rel_tail = path.strip_prefix(input).unwrap_or(path);
                    let combined = if rel_tail.as_os_str().is_empty() {
                        PathBuf::from(root_name)
                    } else {
                        Path::new(root_name).join(rel_tail)
                    };
                    let rel = sanitize_rel_path(&combined)?;
                    if path.is_dir() {
                        builder.append_dir(&rel, path)?;
                    } else if path.is_file() {
                        let sz = fs::metadata(path)?.len();
                        builder.append_path_with_name(path, &rel)?;
                        processed += sz;
                        file_count += 1;
                        reporter.emit(ProgressSnapshot {
                            stage: Stage::Compressing,
                            current_item: rel,
                            bytes_processed: processed,
                            bytes_total: total_bytes,
                            bytes_written: 0,
                            dedup_saved_bytes: 0,
                            active_engine: format!("Zstd-{level} (tar.zst)"),
                            chunks_total: 0,
                            chunks_unique: 0,
                            throughput_bps: 0.0,
                            elapsed_ms: 0,
                        });
                    }
                }
            }
        }
        Ok(())
    })();

    if let Err(err) = res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    let encoder = builder.into_inner()?;
    let writer = encoder.finish()?;
    writer.into_inner().map_err(|e| e.into_error())?.sync_all()?;
    fs::rename(&tmp_path, output_path)?;

    let compressed_bytes = fs::metadata(output_path)?.len();
    let mut codec_usage = BTreeMap::new();
    codec_usage.insert(format!("Zstd-{level}"), total_bytes);

    reporter.emit(ProgressSnapshot {
        stage: Stage::Completed,
        current_item: output_path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
        bytes_processed: total_bytes,
        bytes_total: total_bytes,
        bytes_written: compressed_bytes,
        dedup_saved_bytes: 0,
        active_engine: format!("Zstd-{level}"),
        chunks_total: 0,
        chunks_unique: 0,
        throughput_bps: 0.0,
        elapsed_ms: 0,
    });

    Ok(CompressionSummary {
        output_path: output_path.to_path_buf(),
        original_bytes: total_bytes,
        compressed_bytes,
        dedup_saved_bytes: 0,
        ecc_bytes: 0,
        file_count,
        superblock_count: 1,
        elapsed_ms: started.elapsed().as_millis() as u64,
        verified: false,
        codec_usage,
        transform_usage: BTreeMap::new(),
    })
}

pub fn list_tar_zst(archive_path: &Path) -> Result<Vec<FileEntry>> {
    let file = File::open(archive_path)?;
    let decoder = zstd::stream::read::Decoder::new(BufReader::new(file))?;
    let mut archive = tar::Archive::new(decoder);
    let mut entries = Vec::new();
    for entry_res in archive.entries()? {
        let entry = entry_res?;
        let path = entry.path()?.to_string_lossy().into_owned();
        let kind = if entry.header().entry_type().is_dir() {
            EntryKind::Directory
        } else if entry.header().entry_type().is_symlink() {
            EntryKind::Symlink
        } else {
            EntryKind::File
        };
        entries.push(FileEntry {
            path,
            kind,
            size: entry.size(),
            unix_mode: entry.header().mode().unwrap_or(0o644),
            mtime_secs: entry.header().mtime().unwrap_or(0) as i64,
            symlink_target: None,
            blake3: [0u8; 32],
            chunks: Vec::new(),
        });
    }
    Ok(entries)
}

pub fn extract_tar_zst(
    archive_path: &Path,
    dest_dir: &Path,
    only_filter: Option<&str>,
    reporter: &ProgressReporter,
    cancel: &CancelToken,
) -> Result<usize> {
    fs::create_dir_all(dest_dir)?;
    let file = File::open(archive_path)?;
    let decoder = zstd::stream::read::Decoder::new(BufReader::new(file))?;
    let mut archive = tar::Archive::new(decoder);
    let mut count = 0usize;
    let mut bytes = 0u64;

    for entry_res in archive.entries()? {
        if cancel.is_cancelled() {
            return Err(PackboyError::Cancelled);
        }
        let mut entry = entry_res?;
        let raw_path = entry.path()?.into_owned();
        let safe_rel = sanitize_rel_path(&raw_path)?;
        if let Some(f) = only_filter {
            if !(safe_rel == f || safe_rel.starts_with(&format!("{f}/")) || safe_rel.contains(f)) {
                continue;
            }
        }
        let out_path = dest_dir.join(&safe_rel);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let sz = entry.size();
        entry.unpack(&out_path)?;
        if !entry.header().entry_type().is_dir() {
            count += 1;
            bytes += sz;
        }
        reporter.emit(ProgressSnapshot {
            stage: Stage::Extracting,
            current_item: safe_rel,
            bytes_processed: bytes,
            bytes_total: bytes,
            bytes_written: bytes,
            dedup_saved_bytes: 0,
            active_engine: "tar.zst".into(),
            chunks_total: 0,
            chunks_unique: 0,
            throughput_bps: 0.0,
            elapsed_ms: 0,
        });
    }

    Ok(count)
}

fn compute_total_bytes(inputs: &[PathBuf]) -> u64 {
    let mut total = 0u64;
    for p in inputs {
        if p.is_file() {
            total += fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        } else if p.is_dir() {
            for e in WalkDir::new(p).into_iter().flatten() {
                if e.file_type().is_file() {
                    total += e.metadata().map(|m| m.len()).unwrap_or(0);
                }
            }
        }
    }
    total
}
