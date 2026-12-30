use crate::codecs::decompress_superblock;
use crate::error::{PackboyError, Result};
use crate::format::spec::{
    ArchiveIndex, EntryKind, IntegrityReport, PboyHeader, PboyTrailer, SuperblockRecord,
    FLAG_ECC_ENABLED, FORMAT_VERSION, HEADER_SIZE, TRAILER_SIZE,
};
use crate::format::writer::{compute_merkle_root, sanitize_rel_path};
use crate::integrity::ecc::recover_ecc;
use crate::progress::{CancelToken, ProgressReporter, ProgressSnapshot, Stage};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

/// Reads and verifies the header, trailer, and compressed seekable footer of a `.pboy` archive.
pub fn read_index(archive_path: &Path) -> Result<(PboyHeader, ArchiveIndex)> {
    let mut file = File::open(archive_path)?;
    let file_len = file.metadata()?.len();
    if file_len < (HEADER_SIZE + TRAILER_SIZE) as u64 {
        return Err(PackboyError::InvalidArchive(
            "file is too small to be a valid .pboy archive".into(),
        ));
    }

    let mut hdr_buf = [0u8; HEADER_SIZE];
    file.read_exact(&mut hdr_buf)?;
    let header = PboyHeader::from_bytes(&hdr_buf).ok_or_else(|| {
        PackboyError::InvalidArchive("invalid .pboy header magic".into())
    })?;
    if header.version > FORMAT_VERSION {
        return Err(PackboyError::UnsupportedVersion(header.version));
    }

    file.seek(SeekFrom::End(-(TRAILER_SIZE as i64)))?;
    let mut trl_buf = [0u8; TRAILER_SIZE];
    file.read_exact(&mut trl_buf)?;
    let trailer = PboyTrailer::from_bytes(&trl_buf).ok_or_else(|| {
        PackboyError::InvalidArchive("invalid .pboy trailer magic (archive may be truncated)".into())
    })?;

    if trailer.footer_offset + trailer.footer_len > file_len - TRAILER_SIZE as u64 {
        return Err(PackboyError::InvalidArchive(
            "footer bounds exceed archive size".into(),
        ));
    }

    file.seek(SeekFrom::Start(trailer.footer_offset))?;
    let mut comp_footer = vec![0u8; trailer.footer_len as usize];
    file.read_exact(&mut comp_footer)?;

    let actual_footer_hash = *blake3::hash(&comp_footer).as_bytes();
    if actual_footer_hash != trailer.footer_blake3 {
        return Err(PackboyError::ChecksumMismatch(
            "archive footer BLAKE3 checksum mismatch".into(),
        ));
    }

    let raw_footer = crate::codecs::zstd_codec::decompress(&comp_footer)?;
    let index: ArchiveIndex = bincode::deserialize(&raw_footer)?;
    Ok((header, index))
}

/// Deeply verifies header, footer, Merkle root, and EVERY superblock's BLAKE3 integrity.
pub fn verify_pboy(
    archive_path: &Path,
    reporter: &ProgressReporter,
    cancel: &CancelToken,
) -> Result<IntegrityReport> {
    let (header, index) = read_index(archive_path)?;
    let ecc_enabled = (header.flags & FLAG_ECC_ENABLED) != 0;

    let expected_merkle = compute_merkle_root(&index.superblocks, &index.entries);
    let merkle_valid = expected_merkle == index.stats.merkle_root;

    let mut file = File::open(archive_path)?;
    let total_sb = index.superblocks.len();
    let total_bytes: u64 = index.superblocks.iter().map(|s| s.comp_len as u64).sum();
    let mut processed = 0u64;

    let mut healthy = 0usize;
    let mut corrupted = 0usize;
    let mut unrecoverable = 0usize;
    let mut details = Vec::new();

    if !merkle_valid {
        details.push("Archive Merkle root mismatch!".into());
    }

    for sb in &index.superblocks {
        if cancel.is_cancelled() {
            return Err(PackboyError::Cancelled);
        }

        let payload = read_slice(&mut file, sb.payload_offset, sb.comp_len as usize)?;
        let actual_hash = *blake3::hash(&payload).as_bytes();

        if actual_hash == sb.comp_blake3 {
            healthy += 1;
        } else {
            corrupted += 1;
            if let Some(ecc_rec) = &sb.ecc {
                let parity = read_slice(&mut file, ecc_rec.parity_offset, ecc_rec.parity_len as usize)?;
                match recover_ecc(
                    &payload,
                    &parity,
                    sb.comp_len as usize,
                    &sb.comp_blake3,
                    ecc_rec,
                ) {
                    Ok((_healed, _hp, bad_shards)) => {
                        details.push(format!(
                            "Superblock #{} corrupted ({bad_shards} shard(s) damaged) — RECOVERABLE via Reed-Solomon ECC",
                            sb.id
                        ));
                    }
                    Err(e) => {
                        unrecoverable += 1;
                        details.push(format!(
                            "Superblock #{} corrupted and UNRECOVERABLE: {e}",
                            sb.id
                        ));
                    }
                }
            } else {
                unrecoverable += 1;
                details.push(format!(
                    "Superblock #{} corrupted (no ECC parity enabled)",
                    sb.id
                ));
            }
        }

        processed += sb.comp_len as u64;
        reporter.emit(ProgressSnapshot {
            stage: Stage::Verifying,
            current_item: format!("Checking superblock #{} / {total_sb}", sb.id + 1),
            bytes_processed: processed,
            bytes_total: total_bytes,
            bytes_written: 0,
            dedup_saved_bytes: index.stats.dedup_saved_bytes,
            active_engine: "BLAKE3".into(),
            chunks_total: index.stats.chunks_total,
            chunks_unique: index.stats.chunks_unique,
            throughput_bps: 0.0,
            elapsed_ms: 0,
        });
    }

    reporter.emit(ProgressSnapshot {
        stage: Stage::Completed,
        current_item: "Verification finished".into(),
        bytes_processed: total_bytes,
        bytes_total: total_bytes,
        bytes_written: 0,
        dedup_saved_bytes: index.stats.dedup_saved_bytes,
        active_engine: "BLAKE3".into(),
        chunks_total: index.stats.chunks_total,
        chunks_unique: index.stats.chunks_unique,
        throughput_bps: 0.0,
        elapsed_ms: 0,
    });

    Ok(IntegrityReport {
        total_superblocks: total_sb,
        healthy_superblocks: healthy,
        corrupted_superblocks: corrupted,
        repaired_superblocks: 0,
        repaired_shards: 0,
        unrecoverable_superblocks: unrecoverable,
        footer_valid: true,
        merkle_valid,
        ecc_enabled,
        details,
    })
}

/// Repairs corrupted superblocks in-place using Reed-Solomon ECC parity shards.
pub fn repair_pboy(
    archive_path: &Path,
    reporter: &ProgressReporter,
    cancel: &CancelToken,
) -> Result<IntegrityReport> {
    let (header, index) = read_index(archive_path)?;
    let ecc_enabled = (header.flags & FLAG_ECC_ENABLED) != 0;
    if !ecc_enabled {
        return Err(PackboyError::EccRecoveryFailed(
            "this archive was created without Reed-Solomon ECC parity".into(),
        ));
    }

    let expected_merkle = compute_merkle_root(&index.superblocks, &index.entries);
    let merkle_valid = expected_merkle == index.stats.merkle_root;

    let mut file = OpenOptions::new().read(true).write(true).open(archive_path)?;
    let total_sb = index.superblocks.len();
    let total_bytes: u64 = index.superblocks.iter().map(|s| s.comp_len as u64).sum();
    let mut processed = 0u64;

    let mut healthy = 0usize;
    let mut repaired_blocks = 0usize;
    let mut repaired_shards = 0usize;
    let mut unrecoverable = 0usize;
    let mut details = Vec::new();

    for sb in &index.superblocks {
        if cancel.is_cancelled() {
            return Err(PackboyError::Cancelled);
        }

        let payload = read_slice(&mut file, sb.payload_offset, sb.comp_len as usize)?;
        let actual_hash = *blake3::hash(&payload).as_bytes();

        if actual_hash == sb.comp_blake3 {
            healthy += 1;
        } else if let Some(ecc_rec) = &sb.ecc {
            let parity = read_slice(&mut file, ecc_rec.parity_offset, ecc_rec.parity_len as usize)?;
            match recover_ecc(
                &payload,
                &parity,
                sb.comp_len as usize,
                &sb.comp_blake3,
                ecc_rec,
            ) {
                Ok((healed_payload, healed_parity, bad_shards)) => {
                    file.seek(SeekFrom::Start(sb.payload_offset))?;
                    file.write_all(&healed_payload)?;
                    file.seek(SeekFrom::Start(ecc_rec.parity_offset))?;
                    file.write_all(&healed_parity)?;
                    repaired_blocks += 1;
                    repaired_shards += bad_shards;
                    healthy += 1;
                    details.push(format!(
                        "Superblock #{}: healed {bad_shards} damaged shard(s) and verified BLAKE3 ✓",
                        sb.id
                    ));
                }
                Err(e) => {
                    unrecoverable += 1;
                    details.push(format!("Superblock #{}: unrecoverable ({e})", sb.id));
                }
            }
        } else {
            unrecoverable += 1;
            details.push(format!("Superblock #{}: no ECC record present", sb.id));
        }

        processed += sb.comp_len as u64;
        reporter.emit(ProgressSnapshot {
            stage: Stage::Repairing,
            current_item: format!("Checking/healing superblock #{} / {total_sb}", sb.id + 1),
            bytes_processed: processed,
            bytes_total: total_bytes,
            bytes_written: 0,
            dedup_saved_bytes: index.stats.dedup_saved_bytes,
            active_engine: "Reed-Solomon ECC".into(),
            chunks_total: index.stats.chunks_total,
            chunks_unique: index.stats.chunks_unique,
            throughput_bps: 0.0,
            elapsed_ms: 0,
        });
    }

    file.sync_all()?;

    reporter.emit(ProgressSnapshot {
        stage: Stage::Completed,
        current_item: "Repair completed".into(),
        bytes_processed: total_bytes,
        bytes_total: total_bytes,
        bytes_written: 0,
        dedup_saved_bytes: index.stats.dedup_saved_bytes,
        active_engine: "Reed-Solomon ECC".into(),
        chunks_total: index.stats.chunks_total,
        chunks_unique: index.stats.chunks_unique,
        throughput_bps: 0.0,
        elapsed_ms: 0,
    });

    Ok(IntegrityReport {
        total_superblocks: total_sb,
        healthy_superblocks: healthy,
        corrupted_superblocks: unrecoverable,
        repaired_superblocks: repaired_blocks,
        repaired_shards,
        unrecoverable_superblocks: unrecoverable,
        footer_valid: true,
        merkle_valid,
        ecc_enabled,
        details,
    })
}

/// Bounded LRU-like cache of decompressed superblocks so extraction uses tiny RAM even on 100GB archives.
struct SuperblockCache {
    max_entries: usize,
    order: VecDeque<u32>,
    map: HashMap<u32, Vec<u8>>,
}

impl SuperblockCache {
    fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            order: VecDeque::new(),
            map: HashMap::new(),
        }
    }

    fn get_or_load<'a>(
        &'a mut self,
        sb: &SuperblockRecord,
        file: &mut File,
    ) -> Result<&'a [u8]> {
        if !self.map.contains_key(&sb.id) {
            let mut payload = read_slice(file, sb.payload_offset, sb.comp_len as usize)?;

            // Transparent self-healing on read if corruption occurs and ECC is present!
            let actual_hash = *blake3::hash(&payload).as_bytes();
            if actual_hash != sb.comp_blake3 {
                if let Some(ecc_rec) = &sb.ecc {
                    let parity =
                        read_slice(file, ecc_rec.parity_offset, ecc_rec.parity_len as usize)?;
                    let (healed, _, _) = recover_ecc(
                        &payload,
                        &parity,
                        sb.comp_len as usize,
                        &sb.comp_blake3,
                        ecc_rec,
                    )?;
                    payload = healed;
                } else {
                    return Err(PackboyError::ChecksumMismatch(format!(
                        "superblock #{} payload corrupted and no ECC parity available",
                        sb.id
                    )));
                }
            }

            let raw = decompress_superblock(
                sb.codec,
                sb.transform,
                &payload,
                sb.transformed_len as usize,
                sb.raw_len as usize,
                &sb.comp_blake3,
                &sb.raw_blake3,
            )?;

            if self.map.len() >= self.max_entries {
                if let Some(oldest) = self.order.pop_front() {
                    self.map.remove(&oldest);
                }
            }
            self.order.push_back(sb.id);
            self.map.insert(sb.id, raw);
        }

        Ok(self.map.get(&sb.id).unwrap())
    }
}

/// Extracts all files (or only paths matching `only_filter`) from a `.pboy` archive,
/// verifying EVERY single file's end-to-end `BLAKE3` hash upon write.
pub fn extract_pboy(
    archive_path: &Path,
    dest_dir: &Path,
    only_filter: Option<&str>,
    reporter: &ProgressReporter,
    cancel: &CancelToken,
) -> Result<usize> {
    let (_header, index) = read_index(archive_path)?;
    fs::create_dir_all(dest_dir)?;

    let mut file = File::open(archive_path)?;
    let mut cache = SuperblockCache::new(6);

    let selected: Vec<_> = index
        .entries
        .iter()
        .filter(|e| match only_filter {
            None => true,
            Some(f) => e.path == f || e.path.starts_with(&format!("{f}/")) || e.path.contains(f),
        })
        .collect();

    let total_bytes: u64 = selected
        .iter()
        .filter(|e| e.kind == EntryKind::File)
        .map(|e| e.size)
        .sum();
    let mut extracted_bytes = 0u64;
    let mut extracted_files = 0usize;

    for entry in selected {
        if cancel.is_cancelled() {
            return Err(PackboyError::Cancelled);
        }

        // Security: reject Zip-Slip / path traversal in archive index.
        let safe_rel = sanitize_rel_path(Path::new(&entry.path))?;
        let target_path = dest_dir.join(&safe_rel);

        match entry.kind {
            EntryKind::Directory => {
                fs::create_dir_all(&target_path)?;
            }
            EntryKind::Symlink => {
                if let Some(parent) = target_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                if target_path.exists() || fs::symlink_metadata(&target_path).is_ok() {
                    let _ = fs::remove_file(&target_path);
                }
                if let Some(link_target) = &entry.symlink_target {
                    symlink(link_target, &target_path)?;
                }
            }
            EntryKind::File => {
                if let Some(parent) = target_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let out_f = File::create(&target_path)?;
                let mut writer = BufWriter::with_capacity(256 * 1024, out_f);
                let mut file_hasher = blake3::Hasher::new();

                for cref in &entry.chunks {
                    let sb = index
                        .superblocks
                        .get(cref.superblock_id as usize)
                        .ok_or_else(|| {
                            PackboyError::InvalidArchive(format!(
                                "missing superblock #{}",
                                cref.superblock_id
                            ))
                        })?;
                    let sb_raw = cache.get_or_load(sb, &mut file)?;
                    let start = cref.offset as usize;
                    let end = start + cref.len as usize;
                    if end > sb_raw.len() {
                        return Err(PackboyError::InvalidArchive(format!(
                            "chunk slice out of superblock bounds for {}",
                            entry.path
                        )));
                    }
                    let slice = &sb_raw[start..end];
                    writer.write_all(slice)?;
                    file_hasher.update(slice);
                    extracted_bytes += slice.len() as u64;
                }

                writer.flush()?;
                drop(writer);

                let actual_file_hash = *file_hasher.finalize().as_bytes();
                if actual_file_hash != entry.blake3 {
                    let _ = fs::remove_file(&target_path);
                    return Err(PackboyError::ChecksumMismatch(format!(
                        "extracted file '{}' failed BLAKE3 integrity verification",
                        entry.path
                    )));
                }

                // Restore Unix file permissions (safe mask: rwxrwxrwx).
                let perms = fs::Permissions::from_mode(entry.unix_mode & 0o777);
                let _ = fs::set_permissions(&target_path, perms);

                extracted_files += 1;
                reporter.emit(ProgressSnapshot {
                    stage: Stage::Extracting,
                    current_item: entry.path.clone(),
                    bytes_processed: extracted_bytes,
                    bytes_total: total_bytes,
                    bytes_written: extracted_bytes,
                    dedup_saved_bytes: index.stats.dedup_saved_bytes,
                    active_engine: "BLAKE3 Verified".into(),
                    chunks_total: index.stats.chunks_total,
                    chunks_unique: index.stats.chunks_unique,
                    throughput_bps: 0.0,
                    elapsed_ms: 0,
                });
            }
        }
    }

    reporter.emit(ProgressSnapshot {
        stage: Stage::Completed,
        current_item: format!("Extracted {extracted_files} file(s)"),
        bytes_processed: total_bytes,
        bytes_total: total_bytes,
        bytes_written: extracted_bytes,
        dedup_saved_bytes: index.stats.dedup_saved_bytes,
        active_engine: "BLAKE3 Verified".into(),
        chunks_total: index.stats.chunks_total,
        chunks_unique: index.stats.chunks_unique,
        throughput_bps: 0.0,
        elapsed_ms: 0,
    });

    Ok(extracted_files)
}

fn read_slice(file: &mut File, offset: u64, len: usize) -> Result<Vec<u8>> {
    file.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf)?;
    Ok(buf)
}
