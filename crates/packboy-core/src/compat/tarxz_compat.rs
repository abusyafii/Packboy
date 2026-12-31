use crate::error::{PackboyError, Result};
use crate::filter::{rel_path_to_unix, InputFilter};
use crate::format::reader::{resolve_output_path, validate_symlink_target};
use crate::format::spec::{CompressionSummary, EntryKind, FileEntry};
use crate::format::writer::sanitize_rel_path;
use crate::profile::{CompressOptions, ExtractOptions, Profile};
use crate::progress::{CancelToken, ProgressReporter, ProgressSnapshot, Stage};
use lzma_rust2::{XZOptions, XZReader, XZWriter};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::time::Instant;
use walkdir::WalkDir;

pub fn compress_tar_xz(
    inputs: &[PathBuf],
    output_path: &Path,
    options: &CompressOptions,
    reporter: &ProgressReporter,
    cancel: &CancelToken,
) -> Result<CompressionSummary> {
    let started = Instant::now();
    let preset: u32 = match options.profile {
        Profile::Fast => 2,
        Profile::Balanced => 5,
        Profile::High => 6,
        Profile::Ultra => 7,
        Profile::Extreme => 9,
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
    let encoder = XZWriter::new(BufWriter::new(file), XZOptions::with_preset(preset))
        .map_err(|e| PackboyError::Codec {
            codec: "XZ",
            message: e.to_string(),
        })?;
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
                    active_engine: format!("XZ-{preset} (tar.xz)"),
                    chunks_total: 0,
                    chunks_unique: 0,
                    throughput_bps: 0.0,
                    elapsed_ms: 0,
                });
            } else if input.is_dir() {
                let mut filter =
                    InputFilter::new(&options.exclude_patterns, options.respect_gitignore);
                filter.load_gitignore_in(input, "");
                let mut walker = WalkDir::new(input).into_iter();
                while let Some(entry_res) = walker.next() {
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
                    let rel_unix = rel_path_to_unix(rel_tail);
                    let is_dir = path.is_dir();
                    if !rel_unix.is_empty() && filter.is_excluded(&rel_unix, is_dir) {
                        if is_dir {
                            walker.skip_current_dir();
                        }
                        continue;
                    }
                    if is_dir {
                        filter.load_gitignore_in(path, &rel_unix);
                    }
                    let combined = if rel_tail.as_os_str().is_empty() {
                        PathBuf::from(root_name)
                    } else {
                        Path::new(root_name).join(rel_tail)
                    };
                    let rel = sanitize_rel_path(&combined)?;
                    if is_dir {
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
                            active_engine: format!("XZ-{preset} (tar.xz)"),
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
    let writer = encoder.finish().map_err(|e| PackboyError::Codec {
        codec: "XZ",
        message: e.to_string(),
    })?;
    writer.into_inner().map_err(|e| e.into_error())?.sync_all()?;
    fs::rename(&tmp_path, output_path)?;

    let compressed_bytes = fs::metadata(output_path)?.len();
    let mut codec_usage = BTreeMap::new();
    codec_usage.insert(format!("XZ-{preset}"), processed);

    reporter.emit(ProgressSnapshot {
        stage: Stage::Completed,
        current_item: output_path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
        bytes_processed: processed,
        bytes_total: processed,
        bytes_written: compressed_bytes,
        dedup_saved_bytes: 0,
        active_engine: format!("XZ-{preset}"),
        chunks_total: 0,
        chunks_unique: 0,
        throughput_bps: 0.0,
        elapsed_ms: 0,
    });

    Ok(CompressionSummary {
        output_path: output_path.to_path_buf(),
        original_bytes: processed,
        compressed_bytes,
        dedup_saved_bytes: 0,
        ecc_bytes: 0,
        file_count,
        superblock_count: 1,
        elapsed_ms: started.elapsed().as_millis() as u64,
        verified: false,
        encrypted: false,
        codec_usage,
        transform_usage: BTreeMap::new(),
        volume_paths: Vec::new(),
        base_reused_bytes: 0,
    })
}

pub fn list_tar_xz(archive_path: &Path) -> Result<Vec<FileEntry>> {
    let file = File::open(archive_path)?;
    let decoder = XZReader::new(BufReader::new(file), true);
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

pub fn extract_tar_xz(
    archive_path: &Path,
    dest_dir: &Path,
    options: &ExtractOptions,
    reporter: &ProgressReporter,
    cancel: &CancelToken,
) -> Result<usize> {
    fs::create_dir_all(dest_dir)?;
    let file = File::open(archive_path)?;
    let decoder = XZReader::new(BufReader::new(file), true);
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
        if !options.matches_entry_path(&safe_rel) {
            continue;
        }
        if entry.header().entry_type().is_symlink() {
            if let Some(link) = entry.link_name()? {
                validate_symlink_target(&safe_rel, &link.to_string_lossy())?;
            }
        }
        let raw_out_path = dest_dir.join(&safe_rel);
        let is_dir = entry.header().entry_type().is_dir();
        let out_path = if is_dir {
            raw_out_path
        } else {
            let Some(resolved) = resolve_output_path(&raw_out_path, options.overwrite) else {
                continue;
            };
            resolved
        };
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let sz = entry.size();
        entry.unpack(&out_path)?;
        if !is_dir {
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
            active_engine: "tar.xz".into(),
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
