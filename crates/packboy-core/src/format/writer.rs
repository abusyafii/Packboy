use crate::chunking::fastcdc::{FastCdcConfig, StreamingFastCdc};
use crate::codecs::{compress_superblock, CompressedSuperblock};
use crate::error::{PackboyError, Result};
use crate::format::spec::{
    ArchiveIndex, ArchiveStats, ChunkRef, CompressionSummary, EntryKind, FileEntry, PboyHeader,
    PboyTrailer, SuperblockRecord, FLAG_DEDUP_ENABLED, FLAG_ECC_ENABLED, FORMAT_VERSION,
};
use crate::integrity::ecc::{encode_ecc, EccRecord};
use crate::precond::{classify_path_hint, ContentClass};
use crate::profile::CompressOptions;
use crate::progress::{CancelToken, ProgressReporter, ProgressSnapshot, Stage};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

struct InputItem {
    disk_path: PathBuf,
    archive_path: String,
    kind: EntryKind,
    size: u64,
    unix_mode: u32,
    mtime_secs: i64,
    symlink_target: Option<String>,
    class_hint: ContentClass,
    ext_hint: String,
}

struct EncodedBlock {
    id: u32,
    compressed: CompressedSuperblock,
    ecc: Option<(Vec<u8>, EccRecord)>,
}

/// Sanitizes an archive path so it is strictly relative with forward slashes and no `..`.
pub fn sanitize_rel_path(path: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(PackboyError::InvalidPath(path.to_path_buf()));
            }
        }
    }
    if parts.is_empty() {
        return Err(PackboyError::InvalidPath(path.to_path_buf()));
    }
    Ok(parts.join("/"))
}

fn collect_inputs(inputs: &[PathBuf]) -> Result<(Vec<InputItem>, u64)> {
    let mut items = Vec::new();
    let mut total_bytes = 0u64;

    for input in inputs {
        if !input.exists() && fs::symlink_metadata(input).is_err() {
            return Err(PackboyError::InvalidPath(input.clone()));
        }

        let root_name = input
            .file_name()
            .ok_or_else(|| PackboyError::InvalidPath(input.clone()))?;

        let meta = fs::symlink_metadata(input)?;
        if meta.file_type().is_symlink() {
            let target = fs::read_link(input)?.to_string_lossy().into_owned();
            items.push(InputItem {
                disk_path: input.clone(),
                archive_path: sanitize_rel_path(Path::new(root_name))?,
                kind: EntryKind::Symlink,
                size: 0,
                unix_mode: meta.mode(),
                mtime_secs: meta.mtime(),
                symlink_target: Some(target),
                class_hint: ContentClass::Binary,
                ext_hint: String::new(),
            });
            continue;
        }

        if meta.is_file() {
            let size = meta.len();
            total_bytes += size;
            let ext_hint = input
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            items.push(InputItem {
                disk_path: input.clone(),
                archive_path: sanitize_rel_path(Path::new(root_name))?,
                kind: EntryKind::File,
                size,
                unix_mode: meta.mode(),
                mtime_secs: meta.mtime(),
                symlink_target: None,
                class_hint: classify_path_hint(input),
                ext_hint,
            });
            continue;
        }

        if meta.is_dir() {
            for entry_res in WalkDir::new(input).follow_links(false) {
                let entry = entry_res.map_err(|e| {
                    PackboyError::Io(std::io::Error::new(
                        std::io::ErrorKind::Other,
                        e.to_string(),
                    ))
                })?;
                let path = entry.path();
                let rel = path.strip_prefix(input).unwrap_or(path);
                let combined = if rel.as_os_str().is_empty() {
                    PathBuf::from(root_name)
                } else {
                    Path::new(root_name).join(rel)
                };
                let archive_path = sanitize_rel_path(&combined)?;
                let m = fs::symlink_metadata(path)?;

                if m.file_type().is_symlink() {
                    let target = fs::read_link(path)?.to_string_lossy().into_owned();
                    items.push(InputItem {
                        disk_path: path.to_path_buf(),
                        archive_path,
                        kind: EntryKind::Symlink,
                        size: 0,
                        unix_mode: m.mode(),
                        mtime_secs: m.mtime(),
                        symlink_target: Some(target),
                        class_hint: ContentClass::Binary,
                        ext_hint: String::new(),
                    });
                } else if m.is_dir() {
                    items.push(InputItem {
                        disk_path: path.to_path_buf(),
                        archive_path,
                        kind: EntryKind::Directory,
                        size: 0,
                        unix_mode: m.mode(),
                        mtime_secs: m.mtime(),
                        symlink_target: None,
                        class_hint: ContentClass::Binary,
                        ext_hint: String::new(),
                    });
                } else if m.is_file() {
                    let size = m.len();
                    total_bytes += size;
                    let ext_hint = path
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|s| s.to_ascii_lowercase())
                        .unwrap_or_default();
                    items.push(InputItem {
                        disk_path: path.to_path_buf(),
                        archive_path,
                        kind: EntryKind::File,
                        size,
                        unix_mode: m.mode(),
                        mtime_secs: m.mtime(),
                        symlink_target: None,
                        class_hint: classify_path_hint(path),
                        ext_hint,
                    });
                }
            }
        }
    }

    // Smart Solid Grouping: keep directories/symlinks first, then group regular files by
    // (ContentClass, extension, archive_path) so semantically related files share solid superblocks!
    items.sort_by(|a, b| {
        let a_is_file = a.kind == EntryKind::File;
        let b_is_file = b.kind == EntryKind::File;
        a_is_file
            .cmp(&b_is_file)
            .then_with(|| a.class_hint.cmp(&b.class_hint))
            .then_with(|| a.ext_hint.cmp(&b.ext_hint))
            .then_with(|| a.archive_path.cmp(&b.archive_path))
    });

    Ok((items, total_bytes))
}

/// Computes an archive-wide deterministic BLAKE3 Merkle root across all superblocks & files.
pub fn compute_merkle_root(
    superblocks: &[SuperblockRecord],
    entries: &[FileEntry],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"PACKBOY-MERKLE-V1");
    for sb in superblocks {
        hasher.update(&sb.id.to_le_bytes());
        hasher.update(&sb.raw_blake3);
        hasher.update(&sb.comp_blake3);
    }
    for e in entries {
        hasher.update(e.path.as_bytes());
        hasher.update(&e.size.to_le_bytes());
        hasher.update(&e.blake3);
    }
    *hasher.finalize().as_bytes()
}

/// Streams input files/folders into a `.pboy` archive using bounded memory, global FastCDC dedup,
/// parallel superblock compression, optional Reed-Solomon ECC, and atomic file replacement.
pub fn write_pboy(
    inputs: &[PathBuf],
    output_path: &Path,
    options: &CompressOptions,
    reporter: &ProgressReporter,
    cancel: &CancelToken,
) -> Result<CompressionSummary> {
    let started = Instant::now();

    reporter.emit(ProgressSnapshot {
        stage: Stage::Scanning,
        current_item: "Scanning input files...".into(),
        bytes_processed: 0,
        bytes_total: 0,
        bytes_written: 0,
        dedup_saved_bytes: 0,
        active_engine: options.profile.name().into(),
        chunks_total: 0,
        chunks_unique: 0,
        throughput_bps: 0.0,
        elapsed_ms: 0,
    });

    let (items, total_raw_bytes) = collect_inputs(inputs)?;
    if cancel.is_cancelled() {
        return Err(PackboyError::Cancelled);
    }

    // Create atomic temporary file next to final output path.
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp_path = temp_part_path(output_path);
    let mut out_file = BufWriter::with_capacity(1024 * 1024, File::create(&tmp_path)?);

    let mut flags = 0u16;
    if options.ecc_percent > 0 {
        flags |= FLAG_ECC_ENABLED;
    }
    if options.enable_dedup {
        flags |= FLAG_DEDUP_ENABLED;
    }

    let header = PboyHeader {
        version: FORMAT_VERSION,
        flags,
        profile: options.profile,
        ecc_percent: options.ecc_percent,
    };
    out_file.write_all(&header.to_bytes())?;

    let superblock_target = options.profile.superblock_size();
    let max_workers_by_mem = (options.max_memory_bytes / (superblock_target * 3).max(1)).max(1);
    let num_workers = options.effective_threads().min(max_workers_by_mem).max(1);

    // Choose finer FastCDC chunking for smaller total inputs so dedup still kicks in effectively.
    let cdc_cfg = if total_raw_bytes < 16 * 1024 * 1024 {
        FastCdcConfig::fine()
    } else {
        FastCdcConfig::default()
    };

    let bytes_processed_atomic = Arc::new(AtomicU64::new(0));
    let dedup_saved_atomic = Arc::new(AtomicU64::new(0));
    let chunks_total_atomic = Arc::new(AtomicU64::new(0));
    let chunks_unique_atomic = Arc::new(AtomicU64::new(0));

    let mut entries: Vec<FileEntry> = Vec::with_capacity(items.len());
    let mut superblock_records: Vec<SuperblockRecord> = Vec::new();
    let mut codec_usage: BTreeMap<String, u64> = BTreeMap::new();
    let mut transform_usage: BTreeMap<String, u64> = BTreeMap::new();
    let mut total_compressed_payload_bytes = 0u64;
    let mut total_ecc_bytes = 0u64;
    let mut total_unique_bytes = 0u64;

    let run_res: Result<()> = std::thread::scope(|scope| {
        let (job_tx, job_rx) = crossbeam_channel::bounded::<(u32, Vec<u8>)>(num_workers);
        let (res_tx, res_rx) = crossbeam_channel::bounded::<Result<EncodedBlock>>(num_workers);

        // Spawn compression + ECC worker threads.
        for _ in 0..num_workers {
            let rx = job_rx.clone();
            let tx = res_tx.clone();
            let profile = options.profile;
            let ecc_pct = options.ecc_percent;
            let cancel_c = cancel.clone();

            scope.spawn(move || {
                for (id, raw_block) in rx {
                    if cancel_c.is_cancelled() {
                        let _ = tx.send(Err(PackboyError::Cancelled));
                        break;
                    }
                    let res = compress_superblock(&raw_block, profile).and_then(|compressed| {
                        let ecc = if ecc_pct > 0 && !compressed.payload.is_empty() {
                            Some(encode_ecc(&compressed.payload, ecc_pct)?)
                        } else {
                            None
                        };
                        Ok(EncodedBlock {
                            id,
                            compressed,
                            ecc,
                        })
                    });
                    if tx.send(res).is_err() {
                        break;
                    }
                }
            });
        }
        drop(res_tx);
        drop(job_rx);

        // Spawn dedicated sequential disk writer thread.
        let bp_writer = bytes_processed_atomic.clone();
        let ds_writer = dedup_saved_atomic.clone();
        let ct_writer = chunks_total_atomic.clone();
        let cu_writer = chunks_unique_atomic.clone();
        let reporter_w = reporter.clone();
        let cancel_w = cancel.clone();

        let writer_handle = scope.spawn(move || -> Result<(
            BufWriter<File>,
            Vec<SuperblockRecord>,
            BTreeMap<String, u64>,
            BTreeMap<String, u64>,
            u64,
            u64,
            u64,
        )> {
            let mut offset = crate::format::spec::HEADER_SIZE as u64;
            let mut records = Vec::new();
            let mut codecs: BTreeMap<String, u64> = BTreeMap::new();
            let mut transforms: BTreeMap<String, u64> = BTreeMap::new();
            let mut comp_total = 0u64;
            let mut ecc_total = 0u64;

            for block_res in res_rx {
                if cancel_w.is_cancelled() {
                    return Err(PackboyError::Cancelled);
                }
                let blk = block_res?;
                let payload_offset = offset;
                let comp_len = blk.compressed.payload.len() as u32;
                out_file.write_all(&blk.compressed.payload)?;
                offset += comp_len as u64;
                comp_total += comp_len as u64;

                let ecc_rec = if let Some((parity_bytes, mut rec)) = blk.ecc {
                    rec.parity_offset = offset;
                    out_file.write_all(&parity_bytes)?;
                    offset += parity_bytes.len() as u64;
                    ecc_total += parity_bytes.len() as u64;
                    Some(rec)
                } else {
                    None
                };

                *codecs
                    .entry(blk.compressed.codec.name().to_string())
                    .or_insert(0) += blk.compressed.raw_len as u64;
                *transforms
                    .entry(blk.compressed.transform.name().to_string())
                    .or_insert(0) += blk.compressed.raw_len as u64;

                let active_engine = format!(
                    "{}{}",
                    blk.compressed.codec.name(),
                    if blk.compressed.transform != crate::precond::TransformKind::None {
                        format!(" + {}", blk.compressed.transform.name())
                    } else {
                        String::new()
                    }
                );

                records.push(SuperblockRecord {
                    id: blk.id,
                    payload_offset,
                    comp_len,
                    raw_len: blk.compressed.raw_len,
                    transformed_len: blk.compressed.transformed_len,
                    codec: blk.compressed.codec,
                    transform: blk.compressed.transform,
                    raw_blake3: blk.compressed.raw_blake3,
                    comp_blake3: blk.compressed.comp_blake3,
                    ecc: ecc_rec,
                });

                reporter_w.emit(ProgressSnapshot {
                    stage: Stage::Compressing,
                    current_item: format!("Superblock #{}", blk.id),
                    bytes_processed: bp_writer.load(Ordering::Relaxed),
                    bytes_total: total_raw_bytes,
                    bytes_written: offset,
                    dedup_saved_bytes: ds_writer.load(Ordering::Relaxed),
                    active_engine,
                    chunks_total: ct_writer.load(Ordering::Relaxed),
                    chunks_unique: cu_writer.load(Ordering::Relaxed),
                    throughput_bps: 0.0,
                    elapsed_ms: 0,
                });
            }

            Ok((out_file, records, codecs, transforms, comp_total, ecc_total, offset))
        });

        // Producer loop: stream files via FastCDC, deduplicate, assemble superblocks, send to workers.
        let mut dedup_map: HashMap<[u8; 32], ChunkRef> = HashMap::new();
        let mut cur_sb_id = 0u32;
        let mut cur_sb_buf: Vec<u8> = Vec::with_capacity(superblock_target);
        let mut cur_sb_class: Option<ContentClass> = None;

        for item in &items {
            if cancel.is_cancelled() {
                drop(job_tx);
                let _ = writer_handle.join();
                return Err(PackboyError::Cancelled);
            }

            if item.kind != EntryKind::File {
                entries.push(FileEntry {
                    path: item.archive_path.clone(),
                    kind: item.kind,
                    size: 0,
                    unix_mode: item.unix_mode,
                    mtime_secs: item.mtime_secs,
                    symlink_target: item.symlink_target.clone(),
                    blake3: *blake3::hash(&[]).as_bytes(),
                    chunks: Vec::new(),
                });
                continue;
            }

            // Flush superblock on major content class boundary to keep pre-conditioning pure!
            if let Some(prev_class) = cur_sb_class {
                if prev_class != item.class_hint && !cur_sb_buf.is_empty() {
                    let full = std::mem::replace(
                        &mut cur_sb_buf,
                        Vec::with_capacity(superblock_target),
                    );
                    job_tx
                        .send((cur_sb_id, full))
                        .map_err(|_| PackboyError::Other("worker channel closed".into()))?;
                    cur_sb_id += 1;
                }
            }
            cur_sb_class = Some(item.class_hint);

            let file = File::open(&item.disk_path)?;
            let mut file_hasher = blake3::Hasher::new();
            let mut file_chunks: Vec<ChunkRef> = Vec::new();
            let mut chunker = StreamingFastCdc::new(BufReader::with_capacity(256 * 1024, file), cdc_cfg);

            while let Some(chunk) = chunker.next_chunk()? {
                if cancel.is_cancelled() {
                    drop(job_tx);
                    let _ = writer_handle.join();
                    return Err(PackboyError::Cancelled);
                }

                let clen = chunk.data.len() as u64;
                file_hasher.update(&chunk.data);
                bytes_processed_atomic.fetch_add(clen, Ordering::Relaxed);
                chunks_total_atomic.fetch_add(1, Ordering::Relaxed);

                if options.enable_dedup {
                    if let Some(&existing_ref) = dedup_map.get(&chunk.hash) {
                        dedup_saved_atomic.fetch_add(clen, Ordering::Relaxed);
                        file_chunks.push(existing_ref);
                        continue;
                    }
                }

                // Flush current superblock if adding this chunk would overflow target size.
                if !cur_sb_buf.is_empty() && cur_sb_buf.len() + chunk.data.len() > superblock_target
                {
                    let full = std::mem::replace(
                        &mut cur_sb_buf,
                        Vec::with_capacity(superblock_target),
                    );
                    job_tx
                        .send((cur_sb_id, full))
                        .map_err(|_| PackboyError::Other("worker channel closed".into()))?;
                    cur_sb_id += 1;
                }

                let offset_in_sb = cur_sb_buf.len() as u32;
                cur_sb_buf.extend_from_slice(&chunk.data);
                total_unique_bytes += clen;
                chunks_unique_atomic.fetch_add(1, Ordering::Relaxed);

                let cref = ChunkRef {
                    superblock_id: cur_sb_id,
                    offset: offset_in_sb,
                    len: chunk.data.len() as u32,
                };
                if options.enable_dedup {
                    dedup_map.insert(chunk.hash, cref);
                }
                file_chunks.push(cref);
            }

            entries.push(FileEntry {
                path: item.archive_path.clone(),
                kind: EntryKind::File,
                size: item.size,
                unix_mode: item.unix_mode,
                mtime_secs: item.mtime_secs,
                symlink_target: None,
                blake3: *file_hasher.finalize().as_bytes(),
                chunks: file_chunks,
            });
        }

        // Flush final open superblock.
        if !cur_sb_buf.is_empty() {
            job_tx
                .send((cur_sb_id, cur_sb_buf))
                .map_err(|_| PackboyError::Other("worker channel closed".into()))?;
        }
        drop(job_tx);

        // Wait for writer thread to finish writing all superblocks.
        let (mut final_writer, mut records, codecs, transforms, comp_tot, ecc_tot, footer_offset) =
            writer_handle
                .join()
                .map_err(|_| PackboyError::Other("writer thread panicked".into()))??;

        // Sort records by superblock id so `superblocks[id]` is direct O(1) indexed!
        records.sort_by_key(|r| r.id);

        reporter.emit(ProgressSnapshot {
            stage: Stage::Finalizing,
            current_item: "Writing seekable index footer...".into(),
            bytes_processed: total_raw_bytes,
            bytes_total: total_raw_bytes,
            bytes_written: footer_offset,
            dedup_saved_bytes: dedup_saved_atomic.load(Ordering::Relaxed),
            active_engine: "BLAKE3 Merkle Index".into(),
            chunks_total: chunks_total_atomic.load(Ordering::Relaxed),
            chunks_unique: chunks_unique_atomic.load(Ordering::Relaxed),
            throughput_bps: 0.0,
            elapsed_ms: 0,
        });

        let merkle_root = compute_merkle_root(&records, &entries);
        let stats = ArchiveStats {
            total_raw_bytes,
            total_unique_bytes,
            dedup_saved_bytes: dedup_saved_atomic.load(Ordering::Relaxed),
            total_compressed_payload_bytes: comp_tot,
            total_ecc_bytes: ecc_tot,
            chunks_total: chunks_total_atomic.load(Ordering::Relaxed),
            chunks_unique: chunks_unique_atomic.load(Ordering::Relaxed),
            codec_usage: codecs.clone(),
            transform_usage: transforms.clone(),
            merkle_root,
        };

        let created_unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        let index = ArchiveIndex {
            profile: options.profile,
            ecc_percent: options.ecc_percent,
            created_unix_secs,
            entries: entries.clone(),
            superblocks: records.clone(),
            stats,
        };

        let raw_footer = bincode::serialize(&index)?;
        let comp_footer = crate::codecs::zstd_codec::compress(&raw_footer, 6)?;
        let footer_blake3 = *blake3::hash(&comp_footer).as_bytes();
        let footer_len = comp_footer.len() as u64;

        final_writer.write_all(&comp_footer)?;
        let trailer = PboyTrailer {
            footer_offset,
            footer_len,
            footer_blake3,
        };
        final_writer.write_all(&trailer.to_bytes())?;
        final_writer.flush()?;
        final_writer.into_inner().map_err(|e| e.into_error())?.sync_all()?;

        superblock_records = records;
        codec_usage = codecs;
        transform_usage = transforms;
        total_compressed_payload_bytes = comp_tot;
        total_ecc_bytes = ecc_tot;
        let _ = total_compressed_payload_bytes;
        Ok(())
    });

    if let Err(err) = run_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    // Atomic replacement of destination archive.
    fs::rename(&tmp_path, output_path)?;

    let mut verified = false;
    if options.verify_after_write {
        let report = crate::format::reader::verify_pboy(output_path, reporter, cancel)?;
        if !report.is_healthy() {
            return Err(PackboyError::ChecksumMismatch(
                "post-write BLAKE3 verification failed".into(),
            ));
        }
        verified = true;
    }

    let compressed_bytes = fs::metadata(output_path)?.len();
    let elapsed_ms = started.elapsed().as_millis() as u64;

    reporter.emit(ProgressSnapshot {
        stage: Stage::Completed,
        current_item: output_path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
        bytes_processed: total_raw_bytes,
        bytes_total: total_raw_bytes,
        bytes_written: compressed_bytes,
        dedup_saved_bytes: dedup_saved_atomic.load(Ordering::Relaxed),
        active_engine: options.profile.name().into(),
        chunks_total: chunks_total_atomic.load(Ordering::Relaxed),
        chunks_unique: chunks_unique_atomic.load(Ordering::Relaxed),
        throughput_bps: 0.0,
        elapsed_ms,
    });

    Ok(CompressionSummary {
        output_path: output_path.to_path_buf(),
        original_bytes: total_raw_bytes,
        compressed_bytes,
        dedup_saved_bytes: dedup_saved_atomic.load(Ordering::Relaxed),
        ecc_bytes: total_ecc_bytes,
        file_count: entries.iter().filter(|e| e.kind == EntryKind::File).count(),
        superblock_count: superblock_records.len(),
        elapsed_ms,
        verified,
        codec_usage,
        transform_usage,
    })
}

fn temp_part_path(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".part");
    PathBuf::from(os)
}

#[allow(dead_code)]
fn _assert_read_trait<R: Read>(_r: R) {}
