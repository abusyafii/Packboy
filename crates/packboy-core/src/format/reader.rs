use crate::codecs::{decompress_superblock, decompress_superblock_plaintext};
use crate::crypto::{ArchiveCipher, CryptoHeader, CRYPTO_HEADER_SIZE};
use crate::error::{PackboyError, Result};
use crate::format::spec::{
    ArchiveIndex, ArchiveProbe, DeltaArchiveFooter, DeltaChunkRef, DeltaEntrySource, EntryKind,
    FooterRecoveryMeta, IntegrityReport, PboyHeader, PboyTrailer, PboyTrailerV2, SuperblockRecord,
    FLAG_DELTA_ARCHIVE, FLAG_ECC_ENABLED, FLAG_ENCRYPTED, FLAG_FOOTER_ECC, FORMAT_VERSION,
    HEADER_SIZE, TRAILER_SIZE, TRAILER_V2_COPIES, TRAILER_V2_SIZE,
};
use crate::format::writer::{compute_merkle_root, sanitize_rel_path};
use crate::integrity::ecc::recover_ecc;
use crate::profile::{ArchiveFormat, ExtractOptions, OverwritePolicy};
use crate::progress::{CancelToken, ProgressReporter, ProgressSnapshot, Stage};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

#[derive(Default)]
struct MetadataDiagnostics {
    header_damaged: bool,
    healed_header_bytes: Option<[u8; HEADER_SIZE]>,
    healed_crypto_header_bytes: Option<[u8; CRYPTO_HEADER_SIZE]>,

    footer_damaged: bool,
    footer_bad_shards: usize,
    footer_offset: u64,
    healed_footer_payload: Option<Vec<u8>>,
    footer_parity_offset: u64,
    healed_footer_parity: Option<Vec<u8>>,

    damaged_meta_offsets: Vec<u64>,
    healed_meta_bytes: Option<Vec<u8>>,

    damaged_trailer_offsets: Vec<u64>,
    healed_trailer_bytes: Option<[u8; TRAILER_V2_SIZE]>,
}

pub(crate) struct LoadedArchive {
    pub(crate) header: PboyHeader,
    pub(crate) index: ArchiveIndex,
    pub(crate) delta_footer: Option<DeltaArchiveFooter>,
    pub(crate) cipher: Option<ArchiveCipher>,
    diag: MetadataDiagnostics,
}

enum ParsedTrailer {
    V1(PboyTrailer),
    V2 {
        trailer: PboyTrailerV2,
        damaged_slots: Vec<u64>,
    },
}

fn parse_trailer(file: &mut File, file_len: u64) -> Result<ParsedTrailer> {
    if file_len < (HEADER_SIZE + TRAILER_SIZE) as u64 {
        return Err(PackboyError::InvalidArchive(
            "file is too small to be a valid .pboy archive".into(),
        ));
    }

    // 1. Probe v2 self-verifying trailer slots (Primary at EOF-96, Backups at EOF-192, EOF-288).
    if file_len >= (HEADER_SIZE + TRAILER_V2_SIZE) as u64 {
        let max_slots = TRAILER_V2_COPIES
            .min(((file_len - HEADER_SIZE as u64) / TRAILER_V2_SIZE as u64) as usize);

        let mut found: Option<PboyTrailerV2> = None;
        for slot_from_end in 1..=max_slots {
            let off = file_len - (slot_from_end * TRAILER_V2_SIZE) as u64;
            let raw = read_slice(file, off, TRAILER_V2_SIZE)?;
            let arr: [u8; TRAILER_V2_SIZE] = raw.try_into().unwrap();
            if let Some(t) = PboyTrailerV2::from_bytes_verified(&arr) {
                found = Some(t);
                break;
            }
        }

        if let Some(trailer) = found {
            let mut damaged_slots = Vec::new();
            let has_tmr = (trailer.header_flags & FLAG_FOOTER_ECC) != 0 && trailer.meta_len > 0;
            if has_tmr && file_len >= (TRAILER_V2_COPIES * TRAILER_V2_SIZE) as u64 {
                let expected = trailer.to_bytes();
                for slot_from_end in 1..=TRAILER_V2_COPIES {
                    let off = file_len - (slot_from_end * TRAILER_V2_SIZE) as u64;
                    let raw = read_slice(file, off, TRAILER_V2_SIZE)?;
                    if raw.as_slice() != expected.as_slice() {
                        damaged_slots.push(off);
                    }
                }
            }
            return Ok(ParsedTrailer::V2 {
                trailer,
                damaged_slots,
            });
        }
    }

    // 2. Fallback to v1 56-byte trailer.
    file.seek(SeekFrom::End(-(TRAILER_SIZE as i64)))?;
    let mut trl_buf = [0u8; TRAILER_SIZE];
    file.read_exact(&mut trl_buf)?;
    let trailer = PboyTrailer::from_bytes(&trl_buf).ok_or_else(|| {
        PackboyError::InvalidArchive("invalid .pboy trailer magic (archive may be truncated)".into())
    })?;
    Ok(ParsedTrailer::V1(trailer))
}

fn parse_meta_block(bytes: &[u8]) -> Option<FooterRecoveryMeta> {
    if bytes.len() <= 32 {
        return None;
    }
    let (raw, hash_slice) = bytes.split_at(bytes.len() - 32);
    let actual = *blake3::hash(raw).as_bytes();
    if actual.as_slice() != hash_slice {
        return None;
    }
    bincode::deserialize(raw).ok()
}

/// Fast lightweight probe of a `.pboy` archive (no Argon2id KDF, no full index decompression).
/// Survives corrupted offset-0 headers when v2 redundant trailer is intact.
pub fn peek_pboy(archive_path: &Path) -> Result<ArchiveProbe> {
    let mut file = File::open(archive_path)?;
    let file_len = file.metadata()?.len();
    if file_len < (HEADER_SIZE + TRAILER_SIZE) as u64 {
        return Err(PackboyError::InvalidArchive(
            "file is too small to be a valid .pboy archive".into(),
        ));
    }

    let mut hdr_buf = [0u8; HEADER_SIZE];
    file.read_exact(&mut hdr_buf)?;
    let header_from_start = PboyHeader::from_bytes(&hdr_buf);

    let header = if let Some(h) = header_from_start {
        h
    } else {
        match parse_trailer(&mut file, file_len)? {
            ParsedTrailer::V2 { trailer, .. } => trailer.to_header(),
            ParsedTrailer::V1(_) => {
                return Err(PackboyError::InvalidArchive(
                    "invalid .pboy header magic".into(),
                ));
            }
        }
    };

    if header.version > FORMAT_VERSION {
        return Err(PackboyError::UnsupportedVersion(header.version));
    }

    Ok(ArchiveProbe {
        format: ArchiveFormat::Pboy,
        version: header.version,
        encrypted: (header.flags & FLAG_ENCRYPTED) != 0,
        ecc_enabled: (header.flags & FLAG_ECC_ENABLED) != 0,
        footer_ecc_enabled: (header.flags & FLAG_FOOTER_ECC) != 0,
        is_delta: (header.flags & FLAG_DELTA_ARCHIVE) != 0,
        profile: Some(header.profile),
        ecc_percent: header.ecc_percent,
    })
}

pub(crate) fn load_archive_internal(
    archive_path: &Path,
    password: Option<&str>,
) -> Result<LoadedArchive> {
    let mut file = File::open(archive_path)?;
    let file_len = file.metadata()?.len();

    let parsed_trailer = parse_trailer(&mut file, file_len)?;
    let mut diag = MetadataDiagnostics::default();

    let (footer_offset, footer_len, footer_blake3, recovery_meta_opt, trailer_header_hint) =
        match parsed_trailer {
            ParsedTrailer::V1(t) => {
                if t.footer_offset + t.footer_len > file_len - TRAILER_SIZE as u64 {
                    return Err(PackboyError::InvalidArchive(
                        "footer bounds exceed archive size".into(),
                    ));
                }
                (t.footer_offset, t.footer_len, t.footer_blake3, None, None)
            }
            ParsedTrailer::V2 {
                trailer,
                damaged_slots,
            } => {
                if !damaged_slots.is_empty() {
                    diag.damaged_trailer_offsets = damaged_slots;
                    diag.healed_trailer_bytes = Some(trailer.to_bytes());
                }
                let trailer_region = if (trailer.header_flags & FLAG_FOOTER_ECC) != 0
                    && trailer.meta_len > 0
                {
                    (TRAILER_V2_COPIES * TRAILER_V2_SIZE) as u64
                } else {
                    TRAILER_V2_SIZE as u64
                };
                if trailer.footer_offset + trailer.footer_len > file_len.saturating_sub(trailer_region)
                {
                    return Err(PackboyError::InvalidArchive(
                        "footer bounds exceed archive size".into(),
                    ));
                }

                // Resolve redundant FooterRecoveryMeta if present.
                let mut rec_meta: Option<FooterRecoveryMeta> = None;
                if (trailer.header_flags & FLAG_FOOTER_ECC) != 0 && trailer.meta_len > 32 {
                    let c1_off = trailer.meta_offset;
                    let c2_off = trailer.meta_offset.saturating_add(trailer.meta_len);
                    let limit = file_len.saturating_sub(trailer_region);

                    let c1_bytes = if c1_off + trailer.meta_len <= limit {
                        read_slice(&mut file, c1_off, trailer.meta_len as usize).ok()
                    } else {
                        None
                    };
                    let c2_bytes = if c2_off + trailer.meta_len <= limit {
                        read_slice(&mut file, c2_off, trailer.meta_len as usize).ok()
                    } else {
                        None
                    };

                    let m1 = c1_bytes.as_deref().and_then(parse_meta_block);
                    let m2 = c2_bytes.as_deref().and_then(parse_meta_block);

                    match (m1, m2) {
                        (Some(meta1), Some(_meta2)) => {
                            if c1_bytes != c2_bytes {
                                diag.damaged_meta_offsets.push(c2_off);
                                diag.healed_meta_bytes = c1_bytes;
                            }
                            rec_meta = Some(meta1);
                        }
                        (Some(meta1), None) => {
                            diag.damaged_meta_offsets.push(c2_off);
                            diag.healed_meta_bytes = c1_bytes;
                            rec_meta = Some(meta1);
                        }
                        (None, Some(meta2)) => {
                            diag.damaged_meta_offsets.push(c1_off);
                            diag.healed_meta_bytes = c2_bytes;
                            rec_meta = Some(meta2);
                        }
                        (None, None) => {
                            // Both recovery metadata copies damaged; fall through to try raw read.
                        }
                    }
                }

                (
                    trailer.footer_offset,
                    trailer.footer_len,
                    trailer.footer_blake3,
                    rec_meta,
                    Some(trailer.to_header()),
                )
            }
        };

    // Resolve offset-0 PboyHeader (healing transparently from FooterRecoveryMeta if corrupted).
    file.seek(SeekFrom::Start(0))?;
    let mut disk_hdr_buf = [0u8; HEADER_SIZE];
    file.read_exact(&mut disk_hdr_buf)?;

    let auth_hdr_buf = if let Some(ref rec_meta) = recovery_meta_opt {
        if disk_hdr_buf != rec_meta.header_bytes {
            diag.header_damaged = true;
            diag.healed_header_bytes = Some(rec_meta.header_bytes);
            rec_meta.header_bytes
        } else {
            disk_hdr_buf
        }
    } else {
        disk_hdr_buf
    };

    let header = PboyHeader::from_bytes(&auth_hdr_buf)
        .or(trailer_header_hint)
        .ok_or_else(|| PackboyError::InvalidArchive("invalid .pboy header magic".into()))?;
    if header.version > FORMAT_VERSION {
        return Err(PackboyError::UnsupportedVersion(header.version));
    }

    // Resolve CryptoHeader (offset 32..96) when encrypted.
    let encrypted = (header.flags & FLAG_ENCRYPTED) != 0;
    let cipher = if encrypted {
        if file_len < (HEADER_SIZE + CRYPTO_HEADER_SIZE) as u64 {
            return Err(PackboyError::InvalidArchive(
                "encrypted .pboy archive is missing CryptoHeader".into(),
            ));
        }
        let disk_chdr_vec = read_slice(&mut file, HEADER_SIZE as u64, CRYPTO_HEADER_SIZE)?;
        let disk_chdr_buf: [u8; CRYPTO_HEADER_SIZE] = disk_chdr_vec.try_into().unwrap();

        let auth_chdr_buf = if let Some(ref rec_meta) = recovery_meta_opt {
            if let Some(ref backup_vec) = rec_meta.crypto_header_bytes {
                if backup_vec.len() == CRYPTO_HEADER_SIZE {
                    let backup_arr: [u8; CRYPTO_HEADER_SIZE] = backup_vec.as_slice().try_into().unwrap();
                    if disk_chdr_buf != backup_arr {
                        diag.header_damaged = true;
                        diag.healed_crypto_header_bytes = Some(backup_arr);
                        backup_arr
                    } else {
                        disk_chdr_buf
                    }
                } else {
                    disk_chdr_buf
                }
            } else {
                disk_chdr_buf
            }
        } else {
            disk_chdr_buf
        };

        let chdr = CryptoHeader::from_bytes(&auth_chdr_buf).ok_or_else(|| {
            PackboyError::InvalidArchive("invalid or corrupted .pboy encryption header".into())
        })?;

        let pw = password.ok_or(PackboyError::PasswordRequired)?;
        if pw.is_empty() {
            return Err(PackboyError::PasswordRequired);
        }
        Some(ArchiveCipher::derive_from_header(
            pw.as_bytes(),
            auth_hdr_buf,
            &chdr,
        )?)
    } else {
        None
    };

    // Read & verify footer_payload (with transparent Reed-Solomon ECC healing when available).
    let mut footer_payload = read_slice(&mut file, footer_offset, footer_len as usize)?;
    let actual_footer_hash = *blake3::hash(&footer_payload).as_bytes();
    if actual_footer_hash != footer_blake3 {
        diag.footer_damaged = true;
        if let Some(ref rec_meta) = recovery_meta_opt {
            let ecc_rec = &rec_meta.footer_ecc;
            let parity = read_slice(&mut file, ecc_rec.parity_offset, ecc_rec.parity_len as usize)?;
            let (healed_payload, healed_parity, bad_shards) = recover_ecc(
                &footer_payload,
                &parity,
                footer_len as usize,
                &footer_blake3,
                ecc_rec,
            )?;
            diag.footer_bad_shards = bad_shards;
            diag.footer_offset = footer_offset;
            diag.healed_footer_payload = Some(healed_payload.clone());
            diag.footer_parity_offset = ecc_rec.parity_offset;
            diag.healed_footer_parity = Some(healed_parity);
            footer_payload = healed_payload;
        } else {
            return Err(PackboyError::ChecksumMismatch(
                "archive footer BLAKE3 checksum mismatch".into(),
            ));
        }
    }

    // Decrypt footer_payload if encrypted, then decompress Zstd and deserialize ArchiveIndex.
    let comp_footer = if let Some(ref c) = cipher {
        c.decrypt_footer(&footer_payload)?
    } else {
        footer_payload
    };

    let raw_footer = crate::codecs::zstd_codec::decompress(&comp_footer)?;
    let (index, delta_footer) = if (header.flags & FLAG_DELTA_ARCHIVE) != 0 {
        let delta: DeltaArchiveFooter = bincode::deserialize(&raw_footer)?;
        let idx = delta.index.clone();
        (idx, Some(delta))
    } else {
        let idx: ArchiveIndex = bincode::deserialize(&raw_footer)?;
        (idx, None)
    };

    Ok(LoadedArchive {
        header,
        index,
        delta_footer,
        cipher,
        diag,
    })
}

/// Reads a single superblock's decompressed bytes from an archive (used by delta writer for sub-file chunk indexing).
pub(crate) fn read_superblock_raw(
    sb: &SuperblockRecord,
    cipher: Option<&ArchiveCipher>,
    file: &mut File,
) -> Result<Vec<u8>> {
    let payload = read_slice(file, sb.payload_offset, sb.comp_len as usize)?;
    let actual_hash = *blake3::hash(&payload).as_bytes();
    let parity = if actual_hash != sb.comp_blake3 {
        if let Some(ecc_rec) = &sb.ecc {
            Some(read_slice(
                file,
                ecc_rec.parity_offset,
                ecc_rec.parity_len as usize,
            )?)
        } else {
            return Err(PackboyError::ChecksumMismatch(format!(
                "superblock #{} payload corrupted and no ECC parity available",
                sb.id
            )));
        }
    } else {
        None
    };
    let (_id, raw) = decode_staged_superblock(
        RawDecodeJob {
            sb,
            payload,
            parity,
        },
        cipher,
    )?;
    Ok(raw)
}

/// Reads and verifies the header, trailer, and compressed seekable footer of a `.pboy` archive.
pub fn read_index(archive_path: &Path) -> Result<(PboyHeader, ArchiveIndex)> {
    read_index_with_password(archive_path, None)
}

/// Reads and verifies a `.pboy` archive's index, decrypting with `password` when encrypted.
pub fn read_index_with_password(
    archive_path: &Path,
    password: Option<&str>,
) -> Result<(PboyHeader, ArchiveIndex)> {
    let loaded = load_archive_internal(archive_path, password)?;
    Ok((loaded.header, loaded.index))
}

/// Deeply verifies header, footer, trailer, Merkle root, and EVERY superblock's BLAKE3 integrity.
pub fn verify_pboy(
    archive_path: &Path,
    reporter: &ProgressReporter,
    cancel: &CancelToken,
) -> Result<IntegrityReport> {
    verify_pboy_with_password(archive_path, None, reporter, cancel)
}

/// Deeply verifies an archive (decrypting metadata with `password` when encrypted).
pub fn verify_pboy_with_password(
    archive_path: &Path,
    password: Option<&str>,
    reporter: &ProgressReporter,
    cancel: &CancelToken,
) -> Result<IntegrityReport> {
    verify_pboy_deep(archive_path, password, false, reporter, cancel)
}

/// Verifies header, footer, trailer, Merkle root, and every superblock's BLAKE3 integrity.
///
/// When `deep == true`, every healthy superblock is also decrypted (if encrypted), decompressed,
/// inverse-preconditioned, and verified against its uncompressed `raw_blake3` in parallel batches
/// inside RAM — guaranteeing zero silent codec/transform corruption without writing to disk.
pub fn verify_pboy_deep(
    archive_path: &Path,
    password: Option<&str>,
    deep: bool,
    reporter: &ProgressReporter,
    cancel: &CancelToken,
) -> Result<IntegrityReport> {
    let loaded = load_archive_internal(archive_path, password)?;
    let header = loaded.header;
    let index = loaded.index;
    let diag = loaded.diag;
    let cipher = loaded.cipher.as_ref();

    let ecc_enabled = (header.flags & FLAG_ECC_ENABLED) != 0;
    let encrypted = (header.flags & FLAG_ENCRYPTED) != 0;

    let expected_merkle = compute_merkle_root(&index.superblocks, &index.entries);
    let merkle_valid = expected_merkle == index.stats.merkle_root;

    let header_valid = !diag.header_damaged;
    let footer_valid = !diag.footer_damaged && diag.damaged_meta_offsets.is_empty();
    let trailer_valid = diag.damaged_trailer_offsets.is_empty();

    let mut file = File::open(archive_path)?;
    let total_sb = index.superblocks.len();
    let total_bytes: u64 = index.superblocks.iter().map(|s| s.comp_len as u64).sum();
    let mut processed = 0u64;

    let mut healthy = 0usize;
    let mut corrupted = 0usize;
    let mut unrecoverable = 0usize;
    let mut details = Vec::new();

    if diag.header_damaged {
        details.push(
            "Archive header / CryptoHeader at offset 0 corrupted — RECOVERABLE via redundant backup"
                .into(),
        );
    }
    if diag.footer_damaged {
        details.push(format!(
            "Archive index footer corrupted ({} shard(s) damaged) — RECOVERABLE via Reed-Solomon ECC",
            diag.footer_bad_shards
        ));
    }
    if !diag.damaged_meta_offsets.is_empty() {
        details.push(format!(
            "Footer ECC recovery metadata copy damaged ({} copy) — RECOVERABLE via redundant copy",
            diag.damaged_meta_offsets.len()
        ));
    }
    if !diag.damaged_trailer_offsets.is_empty() {
        details.push(format!(
            "EOF trailer copy damaged ({} of {} copies) — RECOVERABLE via TMR backup",
            diag.damaged_trailer_offsets.len(),
            TRAILER_V2_COPIES
        ));
    }
    if !merkle_valid {
        details.push("Archive Merkle root mismatch!".into());
    }

    let engine_label = match (deep, encrypted) {
        (true, true) => "Deep Decode + AEAD + BLAKE3",
        (true, false) => "Deep Decode + BLAKE3",
        (false, true) => "BLAKE3 + AEAD",
        (false, false) => "BLAKE3",
    };

    // Bounded parallel batch for deep in-memory decode verification (caps RAM even on multi-GB archives).
    const DEEP_BATCH_MAX_RAW_BYTES: usize = 64 * 1024 * 1024;
    let mut deep_batch: Vec<RawDecodeJob<'_>> = Vec::new();
    let mut deep_batch_raw_bytes = 0usize;

    let flush_deep_batch = |batch: &mut Vec<RawDecodeJob<'_>>,
                            batch_raw: &mut usize,
                            healthy: &mut usize,
                            corrupted: &mut usize,
                            unrecoverable: &mut usize,
                            details: &mut Vec<String>| {
        if batch.is_empty() {
            return;
        }
        let jobs = std::mem::take(batch);
        *batch_raw = 0;
        let results: Vec<(u32, Result<Vec<u8>>)> = jobs
            .into_par_iter()
            .map(|job| {
                let id = job.sb.id;
                match decode_staged_superblock(job, cipher) {
                    Ok((_id, raw)) => (id, Ok(raw)),
                    Err(e) => (id, Err(e)),
                }
            })
            .collect();
        for (id, res) in results {
            match res {
                Ok(_raw) => {
                    *healthy += 1;
                }
                Err(e) => {
                    *corrupted += 1;
                    *unrecoverable += 1;
                    details.push(format!(
                        "Superblock #{id} FAILED deep decode/raw_blake3 verification: {e}"
                    ));
                }
            }
        }
    };

    for sb in &index.superblocks {
        if cancel.is_cancelled() {
            return Err(PackboyError::Cancelled);
        }

        let payload = read_slice(&mut file, sb.payload_offset, sb.comp_len as usize)?;
        let actual_hash = *blake3::hash(&payload).as_bytes();

        if actual_hash == sb.comp_blake3 {
            if deep {
                deep_batch_raw_bytes += sb.raw_len as usize;
                deep_batch.push(RawDecodeJob {
                    sb,
                    payload,
                    parity: None,
                });
                if deep_batch_raw_bytes >= DEEP_BATCH_MAX_RAW_BYTES || deep_batch.len() >= 4 {
                    flush_deep_batch(
                        &mut deep_batch,
                        &mut deep_batch_raw_bytes,
                        &mut healthy,
                        &mut corrupted,
                        &mut unrecoverable,
                        &mut details,
                    );
                }
            } else {
                healthy += 1;
            }
        } else {
            corrupted += 1;
            if let Some(ecc_rec) = &sb.ecc {
                let parity =
                    read_slice(&mut file, ecc_rec.parity_offset, ecc_rec.parity_len as usize)?;
                match recover_ecc(
                    &payload,
                    &parity,
                    sb.comp_len as usize,
                    &sb.comp_blake3,
                    ecc_rec,
                ) {
                    Ok((healed, _hp, bad_shards)) => {
                        if deep {
                            match decode_staged_superblock(
                                RawDecodeJob {
                                    sb,
                                    payload: healed,
                                    parity: None,
                                },
                                cipher,
                            ) {
                                Ok(_) => {
                                    details.push(format!(
                                        "Superblock #{} corrupted ({bad_shards} shard(s) damaged) — RECOVERABLE via Reed-Solomon ECC (deep decode OK)",
                                        sb.id
                                    ));
                                }
                                Err(e) => {
                                    unrecoverable += 1;
                                    details.push(format!(
                                        "Superblock #{} ECC-healed payload FAILED deep decode: {e}",
                                        sb.id
                                    ));
                                }
                            }
                        } else {
                            details.push(format!(
                                "Superblock #{} corrupted ({bad_shards} shard(s) damaged) — RECOVERABLE via Reed-Solomon ECC",
                                sb.id
                            ));
                        }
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
            active_engine: engine_label.into(),
            chunks_total: index.stats.chunks_total,
            chunks_unique: index.stats.chunks_unique,
            throughput_bps: 0.0,
            elapsed_ms: 0,
        });
    }

    flush_deep_batch(
        &mut deep_batch,
        &mut deep_batch_raw_bytes,
        &mut healthy,
        &mut corrupted,
        &mut unrecoverable,
        &mut details,
    );

    reporter.emit(ProgressSnapshot {
        stage: Stage::Completed,
        current_item: if deep {
            "Deep decode verification finished".into()
        } else {
            "Verification finished".into()
        },
        bytes_processed: total_bytes,
        bytes_total: total_bytes,
        bytes_written: 0,
        dedup_saved_bytes: index.stats.dedup_saved_bytes,
        active_engine: engine_label.into(),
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
        header_valid,
        footer_valid,
        trailer_valid,
        metadata_repaired: 0,
        merkle_valid,
        ecc_enabled,
        encrypted,
        details,
    })
}

/// Repairs corrupted metadata and superblocks in-place using Reed-Solomon ECC & redundant copies.
pub fn repair_pboy(
    archive_path: &Path,
    reporter: &ProgressReporter,
    cancel: &CancelToken,
) -> Result<IntegrityReport> {
    repair_pboy_with_password(archive_path, None, reporter, cancel)
}

/// Repairs a damaged `.pboy` archive in-place (decrypting index with `password` if encrypted).
pub fn repair_pboy_with_password(
    archive_path: &Path,
    password: Option<&str>,
    reporter: &ProgressReporter,
    cancel: &CancelToken,
) -> Result<IntegrityReport> {
    let loaded = load_archive_internal(archive_path, password)?;
    let header = loaded.header;
    let index = loaded.index;
    let diag = loaded.diag;

    let ecc_enabled = (header.flags & FLAG_ECC_ENABLED) != 0;
    let encrypted = (header.flags & FLAG_ENCRYPTED) != 0;
    if !ecc_enabled {
        return Err(PackboyError::EccRecoveryFailed(
            "this archive was created without Reed-Solomon ECC parity".into(),
        ));
    }

    let expected_merkle = compute_merkle_root(&index.superblocks, &index.entries);
    let merkle_valid = expected_merkle == index.stats.merkle_root;

    let mut file = OpenOptions::new().read(true).write(true).open(archive_path)?;
    let mut metadata_repaired = 0usize;
    let mut repaired_shards = 0usize;
    let mut details = Vec::new();

    // 1. Heal offset-0 PboyHeader and/or CryptoHeader if corrupted.
    if let Some(hdr_bytes) = diag.healed_header_bytes {
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&hdr_bytes)?;
        metadata_repaired += 1;
        details.push("Header at offset 0 healed from redundant backup ✓".into());
    }
    if let Some(chdr_bytes) = diag.healed_crypto_header_bytes {
        file.seek(SeekFrom::Start(HEADER_SIZE as u64))?;
        file.write_all(&chdr_bytes)?;
        metadata_repaired += 1;
        details.push("CryptoHeader at offset 32 healed from redundant backup ✓".into());
    }

    // 2. Heal footer_payload & footer ECC parity if corrupted.
    if let (Some(healed_footer), Some(healed_parity)) =
        (diag.healed_footer_payload, diag.healed_footer_parity)
    {
        file.seek(SeekFrom::Start(diag.footer_offset))?;
        file.write_all(&healed_footer)?;
        file.seek(SeekFrom::Start(diag.footer_parity_offset))?;
        file.write_all(&healed_parity)?;
        metadata_repaired += 1;
        repaired_shards += diag.footer_bad_shards;
        details.push(format!(
            "Archive index footer healed ({} shard(s)) and verified BLAKE3 ✓",
            diag.footer_bad_shards
        ));
    }

    // 3. Heal damaged FooterRecoveryMeta backup copy.
    if let Some(ref healed_meta) = diag.healed_meta_bytes {
        for &off in &diag.damaged_meta_offsets {
            file.seek(SeekFrom::Start(off))?;
            file.write_all(healed_meta)?;
            metadata_repaired += 1;
        }
        if !diag.damaged_meta_offsets.is_empty() {
            details.push(format!(
                "Footer recovery metadata healed ({} copy restored) ✓",
                diag.damaged_meta_offsets.len()
            ));
        }
    }

    // 4. Heal damaged EOF TrailerV2 copies.
    if let Some(healed_trl) = diag.healed_trailer_bytes {
        for &off in &diag.damaged_trailer_offsets {
            file.seek(SeekFrom::Start(off))?;
            file.write_all(&healed_trl)?;
            metadata_repaired += 1;
        }
        if !diag.damaged_trailer_offsets.is_empty() {
            details.push(format!(
                "EOF trailer healed ({} of {} copies restored) ✓",
                diag.damaged_trailer_offsets.len(),
                TRAILER_V2_COPIES
            ));
        }
    }

    // 5. Heal all corrupted superblocks.
    let total_sb = index.superblocks.len();
    let total_bytes: u64 = index.superblocks.iter().map(|s| s.comp_len as u64).sum();
    let mut processed = 0u64;

    let mut healthy = 0usize;
    let mut repaired_blocks = 0usize;
    let mut unrecoverable = 0usize;

    for sb in &index.superblocks {
        if cancel.is_cancelled() {
            return Err(PackboyError::Cancelled);
        }

        let payload = read_slice(&mut file, sb.payload_offset, sb.comp_len as usize)?;
        let actual_hash = *blake3::hash(&payload).as_bytes();

        if actual_hash == sb.comp_blake3 {
            healthy += 1;
        } else if let Some(ecc_rec) = &sb.ecc {
            let parity =
                read_slice(&mut file, ecc_rec.parity_offset, ecc_rec.parity_len as usize)?;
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
        header_valid: true,
        footer_valid: true,
        trailer_valid: true,
        metadata_repaired,
        merkle_valid,
        ecc_enabled,
        encrypted,
        details,
    })
}

/// Raw compressed superblock payload + optional ECC parity staged for parallel CPU decode.
struct RawDecodeJob<'a> {
    sb: &'a SuperblockRecord,
    payload: Vec<u8>,
    parity: Option<Vec<u8>>,
}

fn decode_staged_superblock(
    job: RawDecodeJob<'_>,
    cipher: Option<&ArchiveCipher>,
) -> Result<(u32, Vec<u8>)> {
    let sb = job.sb;
    let payload = if let Some(parity) = job.parity {
        let ecc_rec = sb.ecc.as_ref().ok_or_else(|| {
            PackboyError::ChecksumMismatch(format!(
                "superblock #{} payload corrupted and no ECC parity available",
                sb.id
            ))
        })?;
        let (healed, _, _) = recover_ecc(
            &job.payload,
            &parity,
            sb.comp_len as usize,
            &sb.comp_blake3,
            ecc_rec,
        )?;
        healed
    } else {
        job.payload
    };

    let raw = if let Some(c) = cipher {
        let decrypted = c.decrypt_superblock(sb.id, &payload)?;
        decompress_superblock_plaintext(
            sb.codec,
            sb.transform,
            &decrypted,
            sb.transformed_len as usize,
            sb.raw_len as usize,
            &sb.raw_blake3,
        )?
    } else {
        decompress_superblock(
            sb.codec,
            sb.transform,
            &payload,
            sb.transformed_len as usize,
            sb.raw_len as usize,
            &sb.comp_blake3,
            &sb.raw_blake3,
        )?
    };
    Ok((sb.id, raw))
}

/// Bounded LRU-like cache of decompressed superblocks with parallel batch prefetching
/// so extraction saturates multi-core CPUs while keeping RAM strictly bounded.
struct SuperblockCache {
    max_entries: usize,
    batch_size: usize,
    order: VecDeque<u32>,
    map: HashMap<u32, Vec<u8>>,
}

impl SuperblockCache {
    fn new(batch_size: usize) -> Self {
        let batch = batch_size.clamp(1, 8);
        Self {
            max_entries: batch + 2,
            batch_size: batch,
            order: VecDeque::new(),
            map: HashMap::new(),
        }
    }

    fn insert_decoded(&mut self, id: u32, raw: Vec<u8>) {
        if self.map.contains_key(&id) {
            return;
        }
        while self.map.len() >= self.max_entries {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(id);
        self.map.insert(id, raw);
    }

    fn get_or_prefetch<'a>(
        &'a mut self,
        target_id: u32,
        upcoming_ids: &[u32],
        superblocks: &[SuperblockRecord],
        cipher: Option<&ArchiveCipher>,
        file: &mut File,
    ) -> Result<&'a [u8]> {
        if !self.map.contains_key(&target_id) {
            // Gather `target_id` plus up to `batch_size - 1` upcoming uncached superblocks.
            let mut batch_ids: Vec<u32> = Vec::with_capacity(self.batch_size);
            let mut seen: HashSet<u32> = HashSet::with_capacity(self.batch_size);
            batch_ids.push(target_id);
            seen.insert(target_id);

            for &id in upcoming_ids {
                if batch_ids.len() >= self.batch_size {
                    break;
                }
                if !self.map.contains_key(&id) && seen.insert(id) {
                    batch_ids.push(id);
                }
            }

            // Stage A: Sequential disk read for the batch (+ ECC parity only if corrupted).
            let mut jobs: Vec<RawDecodeJob<'_>> = Vec::with_capacity(batch_ids.len());
            for id in batch_ids {
                let sb = superblocks.get(id as usize).ok_or_else(|| {
                    PackboyError::InvalidArchive(format!("missing superblock #{id}"))
                })?;
                let payload = read_slice(file, sb.payload_offset, sb.comp_len as usize)?;
                let actual_hash = *blake3::hash(&payload).as_bytes();
                let parity = if actual_hash != sb.comp_blake3 {
                    if let Some(ecc_rec) = &sb.ecc {
                        Some(read_slice(
                            file,
                            ecc_rec.parity_offset,
                            ecc_rec.parity_len as usize,
                        )?)
                    } else {
                        return Err(PackboyError::ChecksumMismatch(format!(
                            "superblock #{} payload corrupted and no ECC parity available",
                            sb.id
                        )));
                    }
                } else {
                    None
                };
                jobs.push(RawDecodeJob {
                    sb,
                    payload,
                    parity,
                });
            }

            // Stage B: Decode batch in parallel across CPU cores via rayon (fast path for 1 block).
            let decoded_blocks: Vec<(u32, Vec<u8>)> = if jobs.len() == 1 {
                let only = jobs.into_iter().next().unwrap();
                vec![decode_staged_superblock(only, cipher)?]
            } else {
                jobs.into_par_iter()
                    .map(|job| decode_staged_superblock(job, cipher))
                    .collect::<Result<Vec<_>>>()?
            };

            for (id, raw) in decoded_blocks {
                self.insert_decoded(id, raw);
            }
        }

        Ok(self.map.get(&target_id).unwrap())
    }
}

/// Validates that a symlink target stays strictly inside `dest_dir` (blocks absolute links and `..` escape).
pub fn validate_symlink_target(safe_rel: &str, link_target: &str) -> Result<()> {
    let target_path = Path::new(link_target);
    if target_path.is_absolute() {
        return Err(PackboyError::InvalidPath(PathBuf::from(format!(
            "unsafe absolute symlink target '{link_target}' for '{safe_rel}'"
        ))));
    }

    // Start depth at the symlink's parent directory inside dest_dir.
    let mut depth: isize = Path::new(safe_rel)
        .parent()
        .map(|p| {
            p.components()
                .filter(|c| matches!(c, Component::Normal(_)))
                .count() as isize
        })
        .unwrap_or(0);

    for comp in target_path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err(PackboyError::InvalidPath(PathBuf::from(format!(
                        "symlink target '{link_target}' escapes destination directory (from '{safe_rel}')"
                    ))));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(PackboyError::InvalidPath(PathBuf::from(format!(
                    "unsafe symlink target '{link_target}' for '{safe_rel}'"
                ))));
            }
        }
    }

    Ok(())
}

/// Resolves the final destination path according to `OverwritePolicy`.
/// Returns `None` when `OverwritePolicy::Skip` skips an already-existing file/symlink.
pub fn resolve_output_path(target_path: &Path, policy: OverwritePolicy) -> Option<PathBuf> {
    let exists = target_path.exists() || fs::symlink_metadata(target_path).is_ok();
    if !exists {
        return Some(target_path.to_path_buf());
    }
    match policy {
        OverwritePolicy::Overwrite => Some(target_path.to_path_buf()),
        OverwritePolicy::Skip => None,
        OverwritePolicy::Rename => {
            let parent = target_path.parent().unwrap_or_else(|| Path::new("."));
            let stem = target_path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "file".into());
            let ext = target_path
                .extension()
                .map(|e| format!(".{}", e.to_string_lossy()))
                .unwrap_or_default();
            for n in 1u32..100_000 {
                let candidate = parent.join(format!("{stem} ({n}){ext}"));
                if !candidate.exists() && fs::symlink_metadata(&candidate).is_err() {
                    return Some(candidate);
                }
            }
            Some(target_path.to_path_buf())
        }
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
    let opts = ExtractOptions {
        only_filter: only_filter.map(str::to_string),
        ..Default::default()
    };
    extract_pboy_with_options(archive_path, dest_dir, &opts, reporter, cancel)
}

/// Extracts files from a `.pboy` archive (decrypting with `password` when encrypted).
pub fn extract_pboy_with_password(
    archive_path: &Path,
    dest_dir: &Path,
    only_filter: Option<&str>,
    password: Option<&str>,
    reporter: &ProgressReporter,
    cancel: &CancelToken,
) -> Result<usize> {
    let opts = ExtractOptions {
        only_filter: only_filter.map(str::to_string),
        password: password.map(str::to_string),
        ..Default::default()
    };
    extract_pboy_with_options(archive_path, dest_dir, &opts, reporter, cancel)
}

/// Extracts files from a `.pboy` archive with full `ExtractOptions` (filter, selected_paths,
/// password, overwrite policy, parallel multi-thread superblock decoding, incremental delta `--base`,
/// mtime restoration, and symlink-escape protection).
pub fn extract_pboy_with_options(
    archive_path: &Path,
    dest_dir: &Path,
    options: &ExtractOptions,
    reporter: &ProgressReporter,
    cancel: &CancelToken,
) -> Result<usize> {
    let loaded = load_archive_internal(archive_path, options.password.as_deref())?;
    let index = loaded.index;
    let cipher = loaded.cipher;
    let delta_footer = loaded.delta_footer;

    // If this is an incremental delta archive, load & cryptographically verify its base archive.
    let mut base_ctx: Option<(
        crate::split::ResolvedArchive,
        LoadedArchive,
        File,
        SuperblockCache,
    )> = if let Some(ref delta) = delta_footer {
        let base_path = options.base_archive.as_deref().ok_or_else(|| {
            PackboyError::Other(format!(
                "this is an incremental delta .pboy archive (base: '{}'); provide --base <BASE.pboy> to extract",
                delta.base_hint_name
            ))
        })?;
        let resolved_base = crate::split::ResolvedArchive::open(base_path)?;
        let base_pw = options
            .base_password
            .as_deref()
            .or(options.password.as_deref());
        let base_loaded = load_archive_internal(resolved_base.path(), base_pw)?;
        if base_loaded.index.stats.merkle_root != delta.base_merkle_root {
            return Err(PackboyError::ChecksumMismatch(format!(
                "base archive '{}' Merkle root does not match this delta snapshot (expected base '{}')",
                base_path.display(),
                delta.base_hint_name
            )));
        }
        let base_file = File::open(resolved_base.path())?;
        let base_cache = SuperblockCache::new(options.effective_threads());
        Some((resolved_base, base_loaded, base_file, base_cache))
    } else {
        None
    };

    fs::create_dir_all(dest_dir)?;

    let mut file = File::open(archive_path)?;
    let mut cache = SuperblockCache::new(options.effective_threads());

    let selected: Vec<(usize, &_)> = index
        .entries
        .iter()
        .enumerate()
        .filter(|(_, e)| options.matches_entry_path(&e.path))
        .collect();

    // Build ordered sequence of needed local superblock IDs for parallel lookahead prefetching.
    let mut sb_plan: Vec<u32> = Vec::new();
    let mut last_pushed: Option<u32> = None;
    for &(entry_idx, entry) in &selected {
        if entry.kind != EntryKind::File {
            continue;
        }
        if let Some(ref delta) = delta_footer {
            if let Some(Some(DeltaEntrySource::Chunks(dchunks))) = delta.entry_sources.get(entry_idx)
            {
                for dc in dchunks {
                    if let DeltaChunkRef::Local(cref) = dc {
                        if last_pushed != Some(cref.superblock_id) {
                            sb_plan.push(cref.superblock_id);
                            last_pushed = Some(cref.superblock_id);
                        }
                    }
                }
            }
        } else {
            for cref in &entry.chunks {
                if last_pushed != Some(cref.superblock_id) {
                    sb_plan.push(cref.superblock_id);
                    last_pushed = Some(cref.superblock_id);
                }
            }
        }
    }
    let mut plan_cursor = 0usize;

    let total_bytes: u64 = selected
        .iter()
        .filter(|(_, e)| e.kind == EntryKind::File)
        .map(|(_, e)| e.size)
        .sum();
    let mut extracted_bytes = 0u64;
    let mut extracted_files = 0usize;

    for (entry_idx, entry) in selected {
        if cancel.is_cancelled() {
            return Err(PackboyError::Cancelled);
        }

        // Security: reject Zip-Slip / path traversal in archive index.
        let safe_rel = sanitize_rel_path(Path::new(&entry.path))?;
        let raw_target_path = dest_dir.join(&safe_rel);

        match entry.kind {
            EntryKind::Directory => {
                fs::create_dir_all(&raw_target_path)?;
            }
            EntryKind::Symlink => {
                if let Some(link_target) = &entry.symlink_target {
                    validate_symlink_target(&safe_rel, link_target)?;
                    let Some(target_path) =
                        resolve_output_path(&raw_target_path, options.overwrite)
                    else {
                        continue;
                    };
                    if let Some(parent) = target_path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    if target_path.exists() || fs::symlink_metadata(&target_path).is_ok() {
                        let _ = fs::remove_file(&target_path);
                    }
                    symlink(link_target, &target_path)?;
                }
            }
            EntryKind::File => {
                let Some(target_path) = resolve_output_path(&raw_target_path, options.overwrite)
                else {
                    extracted_bytes += entry.size;
                    continue;
                };
                if let Some(parent) = target_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let out_f = File::create(&target_path)?;
                let mut writer = BufWriter::with_capacity(256 * 1024, out_f);
                let mut file_hasher = blake3::Hasher::new();

                if let Some(ref delta) = delta_footer {
                    let src = delta
                        .entry_sources
                        .get(entry_idx)
                        .and_then(|s| s.as_ref())
                        .ok_or_else(|| {
                            PackboyError::InvalidArchive(format!(
                                "missing delta source for '{}'",
                                entry.path
                            ))
                        })?;
                    match src {
                        DeltaEntrySource::BaseFile { base_entry_idx } => {
                            let (_res_base, base_loaded, base_file, base_cache) =
                                base_ctx.as_mut().unwrap();
                            let base_entry = base_loaded
                                .index
                                .entries
                                .get(*base_entry_idx as usize)
                                .ok_or_else(|| {
                                    PackboyError::InvalidArchive(format!(
                                        "invalid base entry index {base_entry_idx} for '{}'",
                                        entry.path
                                    ))
                                })?;
                            for cref in &base_entry.chunks {
                                let sb_raw = base_cache.get_or_prefetch(
                                    cref.superblock_id,
                                    &[],
                                    &base_loaded.index.superblocks,
                                    base_loaded.cipher.as_ref(),
                                    base_file,
                                )?;
                                let start = cref.offset as usize;
                                let end = start + cref.len as usize;
                                if end > sb_raw.len() {
                                    return Err(PackboyError::InvalidArchive(format!(
                                        "base chunk out of bounds for {}",
                                        entry.path
                                    )));
                                }
                                let slice = &sb_raw[start..end];
                                writer.write_all(slice)?;
                                file_hasher.update(slice);
                                extracted_bytes += slice.len() as u64;
                            }
                        }
                        DeltaEntrySource::Chunks(dchunks) => {
                            for dc in dchunks {
                                match dc {
                                    DeltaChunkRef::Base(cref) => {
                                        let (_res_base, base_loaded, base_file, base_cache) =
                                            base_ctx.as_mut().unwrap();
                                        let sb_raw = base_cache.get_or_prefetch(
                                            cref.superblock_id,
                                            &[],
                                            &base_loaded.index.superblocks,
                                            base_loaded.cipher.as_ref(),
                                            base_file,
                                        )?;
                                        let start = cref.offset as usize;
                                        let end = start + cref.len as usize;
                                        if end > sb_raw.len() {
                                            return Err(PackboyError::InvalidArchive(format!(
                                                "base chunk out of bounds for {}",
                                                entry.path
                                            )));
                                        }
                                        let slice = &sb_raw[start..end];
                                        writer.write_all(slice)?;
                                        file_hasher.update(slice);
                                        extracted_bytes += slice.len() as u64;
                                    }
                                    DeltaChunkRef::Local(cref) => {
                                        while plan_cursor < sb_plan.len()
                                            && sb_plan[plan_cursor] != cref.superblock_id
                                        {
                                            plan_cursor += 1;
                                        }
                                        let upcoming = if plan_cursor < sb_plan.len() {
                                            &sb_plan[plan_cursor + 1..]
                                        } else {
                                            &[]
                                        };
                                        let sb_raw = cache.get_or_prefetch(
                                            cref.superblock_id,
                                            upcoming,
                                            &index.superblocks,
                                            cipher.as_ref(),
                                            &mut file,
                                        )?;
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
                                }
                            }
                        }
                    }
                } else {
                    for cref in &entry.chunks {
                        while plan_cursor < sb_plan.len()
                            && sb_plan[plan_cursor] != cref.superblock_id
                        {
                            plan_cursor += 1;
                        }
                        let upcoming = if plan_cursor < sb_plan.len() {
                            &sb_plan[plan_cursor + 1..]
                        } else {
                            &[]
                        };
                        let sb_raw = cache.get_or_prefetch(
                            cref.superblock_id,
                            upcoming,
                            &index.superblocks,
                            cipher.as_ref(),
                            &mut file,
                        )?;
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
                }

                writer.flush()?;
                let out_f = writer.into_inner().map_err(|e| e.into_error())?;

                // Restore modification time (mtime) before applying read-only permissions.
                if entry.mtime_secs > 0 {
                    let mtime = UNIX_EPOCH + Duration::from_secs(entry.mtime_secs as u64);
                    let _ = out_f.set_modified(mtime);
                }
                drop(out_f);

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
                    active_engine: if cipher.is_some() {
                        "AEAD + BLAKE3 Verified".into()
                    } else {
                        "BLAKE3 Verified".into()
                    },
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
        active_engine: if cipher.is_some() {
            "AEAD + BLAKE3 Verified".into()
        } else {
            "BLAKE3 Verified".into()
        },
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
