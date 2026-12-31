use crate::error::{PackboyError, Result};
use crate::filter::{rel_path_to_unix, InputFilter};
use crate::format::reader::resolve_output_path;
use crate::format::spec::{CompressionSummary, EntryKind, FileEntry};
use crate::format::writer::sanitize_rel_path;
use crate::profile::{CompressOptions, ExtractOptions, Profile};
use crate::progress::{CancelToken, ProgressReporter, ProgressSnapshot, Stage};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::time::Instant;
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

pub fn compress_zip(
    inputs: &[PathBuf],
    output_path: &Path,
    options: &CompressOptions,
    reporter: &ProgressReporter,
    cancel: &CancelToken,
) -> Result<CompressionSummary> {
    let started = Instant::now();
    let (method, level) = match options.profile {
        Profile::Fast => (CompressionMethod::Deflated, Some(3)),
        Profile::Balanced => (CompressionMethod::Deflated, Some(6)),
        Profile::High => (CompressionMethod::Deflated, Some(9)),
        Profile::Ultra => (CompressionMethod::Zstd, Some(15)),
        Profile::Extreme => (CompressionMethod::Zstd, Some(19)),
    };

    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let mut total_bytes = 0u64;
    for p in inputs {
        if p.is_file() {
            total_bytes += fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        } else if p.is_dir() {
            for e in WalkDir::new(p).into_iter().flatten() {
                if e.file_type().is_file() {
                    total_bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
                }
            }
        }
    }

    let mut tmp = output_path.as_os_str().to_os_string();
    tmp.push(".part");
    let tmp_path = PathBuf::from(tmp);

    let file = File::create(&tmp_path)?;
    let mut zip_writer = ZipWriter::new(BufWriter::new(file));
    let mut file_opts = SimpleFileOptions::default().compression_method(method);
    if let Some(l) = level {
        file_opts = file_opts.compression_level(Some(l));
    }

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
                zip_writer.start_file(&rel, file_opts)?;
                let mut src = BufReader::new(File::open(input)?);
                let copied = io::copy(&mut src, &mut zip_writer)?;
                processed += copied;
                file_count += 1;
                reporter.emit(ProgressSnapshot {
                    stage: Stage::Compressing,
                    current_item: rel,
                    bytes_processed: processed,
                    bytes_total: total_bytes,
                    bytes_written: 0,
                    dedup_saved_bytes: 0,
                    active_engine: format!("ZIP ({method:?})"),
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
                        zip_writer.add_directory(format!("{rel}/"), file_opts)?;
                    } else if path.is_file() {
                        zip_writer.start_file(&rel, file_opts)?;
                        let mut src = BufReader::new(File::open(path)?);
                        let copied = io::copy(&mut src, &mut zip_writer)?;
                        processed += copied;
                        file_count += 1;
                        reporter.emit(ProgressSnapshot {
                            stage: Stage::Compressing,
                            current_item: rel,
                            bytes_processed: processed,
                            bytes_total: total_bytes,
                            bytes_written: 0,
                            dedup_saved_bytes: 0,
                            active_engine: format!("ZIP ({method:?})"),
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

    let writer = zip_writer.finish()?;
    writer.into_inner().map_err(|e| e.into_error())?.sync_all()?;
    fs::rename(&tmp_path, output_path)?;

    let compressed_bytes = fs::metadata(output_path)?.len();
    let mut codec_usage = BTreeMap::new();
    codec_usage.insert(format!("ZIP-{method:?}"), total_bytes);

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
        active_engine: format!("ZIP-{method:?}"),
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
        superblock_count: file_count,
        elapsed_ms: started.elapsed().as_millis() as u64,
        verified: false,
        encrypted: false,
        codec_usage,
        transform_usage: BTreeMap::new(),
        volume_paths: Vec::new(),
        base_reused_bytes: 0,
    })
}

pub fn list_zip(archive_path: &Path) -> Result<Vec<FileEntry>> {
    let file = File::open(archive_path)?;
    let mut archive = ZipArchive::new(BufReader::new(file))?;
    let mut entries = Vec::with_capacity(archive.len());

    for i in 0..archive.len() {
        let item = archive.by_index(i)?;
        let kind = if item.is_dir() {
            EntryKind::Directory
        } else {
            EntryKind::File
        };
        entries.push(FileEntry {
            path: item.name().trim_end_matches('/').to_string(),
            kind,
            size: item.size(),
            unix_mode: item.unix_mode().unwrap_or(0o644),
            mtime_secs: 0,
            symlink_target: None,
            blake3: [0u8; 32],
            chunks: Vec::new(),
        });
    }
    Ok(entries)
}

pub fn extract_zip(
    archive_path: &Path,
    dest_dir: &Path,
    options: &ExtractOptions,
    reporter: &ProgressReporter,
    cancel: &CancelToken,
) -> Result<usize> {
    fs::create_dir_all(dest_dir)?;
    let file = File::open(archive_path)?;
    let mut archive = ZipArchive::new(BufReader::new(file))?;
    let mut count = 0usize;
    let mut bytes = 0u64;

    for i in 0..archive.len() {
        if cancel.is_cancelled() {
            return Err(PackboyError::Cancelled);
        }
        let mut item = archive.by_index(i)?;
        let Some(enclosed) = item.enclosed_name().map(|p| p.to_path_buf()) else {
            continue;
        };
        let safe_rel = sanitize_rel_path(&enclosed)?;
        if !options.matches_entry_path(&safe_rel) {
            continue;
        }
        let raw_out_path = dest_dir.join(&safe_rel);
        if item.is_dir() {
            fs::create_dir_all(&raw_out_path)?;
        } else {
            let Some(out_path) = resolve_output_path(&raw_out_path, options.overwrite) else {
                continue;
            };
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out_f = BufWriter::new(File::create(&out_path)?);
            let copied = io::copy(&mut item, &mut out_f)?;
            bytes += copied;
            count += 1;
            reporter.emit(ProgressSnapshot {
                stage: Stage::Extracting,
                current_item: safe_rel,
                bytes_processed: bytes,
                bytes_total: bytes,
                bytes_written: bytes,
                dedup_saved_bytes: 0,
                active_engine: "ZIP".into(),
                chunks_total: 0,
                chunks_unique: 0,
                throughput_bps: 0.0,
                elapsed_ms: 0,
            });
        }
    }

    Ok(count)
}
