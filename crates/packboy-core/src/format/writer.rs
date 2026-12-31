use crate::chunking::fastcdc::{FastCdcConfig, StreamingFastCdc};
use crate::codecs::{compress_superblock, CompressedSuperblock};
use crate::crypto::{ArchiveCipher, KdfParams, CRYPTO_HEADER_SIZE};
use crate::error::{PackboyError, Result};
use crate::filter::{rel_path_to_unix, InputFilter};
use crate::format::spec::{
    ArchiveIndex, ArchiveStats, ChunkRef, CompressionSummary, DeltaArchiveFooter, DeltaChunkRef,
    DeltaEntrySource, EntryKind, FileEntry, FooterRecoveryMeta, PboyHeader, PboyTrailer,
    PboyTrailerV2, SuperblockRecord, FLAG_DEDUP_ENABLED, FLAG_DELTA_ARCHIVE, FLAG_ECC_ENABLED,
    FLAG_ENCRYPTED, FLAG_FOOTER_ECC, FORMAT_VERSION, FORMAT_VERSION_V1, HEADER_SIZE,
    TRAILER_V2_COPIES, TRAILER_V2_SIZE,
};
use crate::integrity::ecc::{encode_ecc, EccRecord};
use crate::precond::{classify_path_hint, ContentClass};
use crate::profile::CompressOptions;
use crate::progress::{CancelToken, ProgressReporter, ProgressSnapshot, Stage};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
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

/// Memory-bounded global deduplication index with FIFO eviction.
///
/// Guarantees that even when streaming multi-terabyte datasets with millions of FastCDC chunks,
/// the deduplication table stays strictly inside the user's configured RAM budget.
pub(crate) struct BoundedDedupMap {
    map: HashMap<[u8; 32], ChunkRef>,
    order: VecDeque<[u8; 32]>,
    max_entries: usize,
}

impl BoundedDedupMap {
    /// Approx memory per entry across `HashMap` bucket + `VecDeque` ring slot (~96 bytes).
    const BYTES_PER_ENTRY: usize = 96;

    pub(crate) fn for_memory_budget(max_memory_bytes: usize) -> Self {
        // Dedicate up to 25% of soft memory cap to the dedup index (minimum 4,096 entries = ~384 KiB).
        let cap = (max_memory_bytes / 4 / Self::BYTES_PER_ENTRY).max(4_096);
        Self::with_max_entries(cap)
    }

    pub(crate) fn with_max_entries(max_entries: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(1),
        }
    }

    #[inline]
    pub(crate) fn get(&self, hash: &[u8; 32]) -> Option<&ChunkRef> {
        self.map.get(hash)
    }

    pub(crate) fn insert(&mut self, hash: [u8; 32], cref: ChunkRef) {
        if self.map.contains_key(&hash) {
            return;
        }
        while self.map.len() >= self.max_entries {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            } else {
                break;
            }
        }
        self.map.insert(hash, cref);
        self.order.push_back(hash);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }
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

fn collect_inputs(
    inputs: &[PathBuf],
    exclude_patterns: &[String],
    respect_gitignore: bool,
) -> Result<(Vec<InputItem>, u64)> {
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
            let mut filter = InputFilter::new(exclude_patterns, respect_gitignore);
            filter.load_gitignore_in(input, "");

            let mut walker = WalkDir::new(input).follow_links(false).into_iter();
            while let Some(entry_res) = walker.next() {
                let entry = entry_res.map_err(|e| {
                    PackboyError::Io(std::io::Error::new(
                        std::io::ErrorKind::Other,
                        e.to_string(),
                    ))
                })?;
                let path = entry.path();
                let rel = path.strip_prefix(input).unwrap_or(path);
                let rel_unix = rel_path_to_unix(rel);
                let m = fs::symlink_metadata(path)?;
                let is_dir = m.is_dir();

                if !rel_unix.is_empty() && filter.is_excluded(&rel_unix, is_dir) {
                    if is_dir {
                        walker.skip_current_dir();
                    }
                    continue;
                }
                if is_dir {
                    filter.load_gitignore_in(path, &rel_unix);
                }

                let combined = if rel.as_os_str().is_empty() {
                    PathBuf::from(root_name)
                } else {
                    Path::new(root_name).join(rel)
                };
                let archive_path = sanitize_rel_path(&combined)?;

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
                } else if is_dir {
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

struct BaseDeltaContext {
    _resolved: crate::split::ResolvedArchive,
    loaded: crate::format::reader::LoadedArchive,
    file: File,
    base_hint_name: String,
    by_hash: HashMap<[u8; 32], usize>,
    by_path: HashMap<String, usize>,
    sizes: HashSet<u64>,
    sb_cache: HashMap<u32, Vec<u8>>,
    sb_order: VecDeque<u32>,
}

impl BaseDeltaContext {
    fn open(base_path: &Path, password: Option<&str>) -> Result<Self> {
        let resolved = crate::split::ResolvedArchive::open(base_path)?;
        let loaded = crate::format::reader::load_archive_internal(resolved.path(), password)?;
        if loaded.delta_footer.is_some() {
            return Err(PackboyError::Other(
                "base archive for incremental delta backup must be a full (non-delta) .pboy archive"
                    .into(),
            ));
        }
        let file = File::open(resolved.path())?;
        let base_hint_name = base_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "base.pboy".into());

        let mut by_hash = HashMap::new();
        let mut by_path = HashMap::new();
        let mut sizes = HashSet::new();
        for (idx, e) in loaded.index.entries.iter().enumerate() {
            if e.kind == EntryKind::File {
                by_hash.entry(e.blake3).or_insert(idx);
                by_path.insert(e.path.clone(), idx);
                sizes.insert(e.size);
            }
        }

        Ok(Self {
            _resolved: resolved,
            loaded,
            file,
            base_hint_name,
            by_hash,
            by_path,
            sizes,
            sb_cache: HashMap::new(),
            sb_order: VecDeque::new(),
        })
    }

    fn base_merkle_root(&self) -> [u8; 32] {
        self.loaded.index.stats.merkle_root
    }

    fn get_base_sb(&mut self, sb_id: u32) -> Result<&[u8]> {
        if !self.sb_cache.contains_key(&sb_id) {
            let sb = self
                .loaded
                .index
                .superblocks
                .get(sb_id as usize)
                .ok_or_else(|| {
                    PackboyError::InvalidArchive(format!("missing base superblock #{sb_id}"))
                })?;
            let raw = crate::format::reader::read_superblock_raw(
                sb,
                self.loaded.cipher.as_ref(),
                &mut self.file,
            )?;
            if self.sb_cache.len() >= 4 {
                if let Some(old) = self.sb_order.pop_front() {
                    self.sb_cache.remove(&old);
                }
            }
            self.sb_order.push_back(sb_id);
            self.sb_cache.insert(sb_id, raw);
        }
        Ok(self.sb_cache.get(&sb_id).unwrap())
    }

    /// Indexes FastCDC chunk hashes of an existing base file for sub-file delta reuse.
    fn index_file_chunks(
        &mut self,
        base_entry_idx: usize,
    ) -> Result<(HashMap<[u8; 32], ChunkRef>, FastCdcConfig)> {
        let chunks = self.loaded.index.entries[base_entry_idx].chunks.clone();
        let mut map = HashMap::with_capacity(chunks.len());
        for cref in &chunks {
            let sb_raw = self.get_base_sb(cref.superblock_id)?;
            let start = cref.offset as usize;
            let end = start + cref.len as usize;
            if end <= sb_raw.len() {
                let h = *blake3::hash(&sb_raw[start..end]).as_bytes();
                map.entry(h).or_insert(*cref);
            }
        }
        let cfg = if self.loaded.index.stats.total_raw_bytes < 16 * 1024 * 1024 {
            FastCdcConfig::fine()
        } else {
            FastCdcConfig::default()
        };
        Ok((map, cfg))
    }
}

fn hash_disk_file_blake3(path: &Path) -> Result<[u8; 32]> {
    let mut reader = BufReader::with_capacity(256 * 1024, File::open(path)?);
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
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

    let (items, total_raw_bytes) =
        collect_inputs(inputs, &options.exclude_patterns, options.respect_gitignore)?;
    if cancel.is_cancelled() {
        return Err(PackboyError::Cancelled);
    }

    let mut base_delta: Option<BaseDeltaContext> = if let Some(ref base_path) = options.base_archive
    {
        let base_pw = options
            .base_password
            .as_deref()
            .or(options.password.as_deref());
        Some(BaseDeltaContext::open(base_path, base_pw)?)
    } else {
        None
    };

    let is_delta = base_delta.is_some();
    let encrypted = options.password.is_some();
    let footer_ecc_enabled = options.ecc_percent > 0;
    let use_v2 = encrypted || footer_ecc_enabled || is_delta;

    if let Some(pw) = &options.password {
        if pw.is_empty() {
            return Err(PackboyError::Crypto(
                "encryption password cannot be empty".into(),
            ));
        }
    }

    let mut flags = 0u16;
    if options.ecc_percent > 0 {
        flags |= FLAG_ECC_ENABLED | FLAG_FOOTER_ECC;
    }
    if options.enable_dedup {
        flags |= FLAG_DEDUP_ENABLED;
    }
    if encrypted {
        flags |= FLAG_ENCRYPTED;
    }
    if is_delta {
        flags |= FLAG_DELTA_ARCHIVE;
    }

    let header = PboyHeader {
        version: if use_v2 {
            FORMAT_VERSION
        } else {
            FORMAT_VERSION_V1
        },
        flags,
        profile: options.profile,
        ecc_percent: options.ecc_percent,
    };
    let header_bytes = header.to_bytes();

    // Derive Argon2id key once before spawning workers if encryption is enabled.
    let (crypto_header_bytes, cipher_arc): (Option<[u8; CRYPTO_HEADER_SIZE]>, Option<Arc<ArchiveCipher>>) =
        if let Some(pw) = &options.password {
            reporter.emit(ProgressSnapshot {
                stage: Stage::Scanning,
                current_item: "Deriving Argon2id encryption key...".into(),
                bytes_processed: 0,
                bytes_total: total_raw_bytes,
                bytes_written: 0,
                dedup_saved_bytes: 0,
                active_engine: "Argon2id + XChaCha20-Poly1305".into(),
                chunks_total: 0,
                chunks_unique: 0,
                throughput_bps: 0.0,
                elapsed_ms: 0,
            });
            let (chdr, cipher) =
                ArchiveCipher::derive_new(pw.as_bytes(), header_bytes, KdfParams::standard())?;
            (Some(chdr.to_bytes()), Some(Arc::new(cipher)))
        } else {
            (None, None)
        };

    // Create atomic temporary file next to final output path.
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp_path = temp_part_path(output_path);
    let mut out_file = BufWriter::with_capacity(1024 * 1024, File::create(&tmp_path)?);

    out_file.write_all(&header_bytes)?;
    let mut initial_data_offset = HEADER_SIZE as u64;
    if let Some(chdr_bytes) = &crypto_header_bytes {
        out_file.write_all(chdr_bytes)?;
        initial_data_offset += CRYPTO_HEADER_SIZE as u64;
    }

    let superblock_target = options.profile.superblock_size();
    let worker_mem = options.profile.worker_memory_estimate().max(1);
    let max_workers_by_mem = (options.max_memory_bytes / worker_mem).max(1);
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
    let mut base_reused_bytes = 0u64;
    let mut delta_entry_sources: Vec<Option<DeltaEntrySource>> = if is_delta {
        Vec::with_capacity(items.len())
    } else {
        Vec::new()
    };

    let run_res: Result<()> = std::thread::scope(|scope| {
        let (job_tx, job_rx) = crossbeam_channel::bounded::<(u32, Vec<u8>)>(num_workers);
        let (res_tx, res_rx) = crossbeam_channel::bounded::<Result<EncodedBlock>>(num_workers);

        // Spawn compression + AEAD encryption + ECC worker threads.
        for _ in 0..num_workers {
            let rx = job_rx.clone();
            let tx = res_tx.clone();
            let profile = options.profile;
            let ecc_pct = options.ecc_percent;
            let cancel_c = cancel.clone();
            let cipher_w = cipher_arc.clone();

            scope.spawn(move || {
                for (id, raw_block) in rx {
                    if cancel_c.is_cancelled() {
                        let _ = tx.send(Err(PackboyError::Cancelled));
                        break;
                    }
                    let res = compress_superblock(&raw_block, profile).and_then(|mut compressed| {
                        if let Some(c) = &cipher_w {
                            let ciphertext = c.encrypt_superblock(id, &compressed.payload)?;
                            compressed.comp_blake3 = *blake3::hash(&ciphertext).as_bytes();
                            compressed.payload = ciphertext;
                        }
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
            let mut offset = initial_data_offset;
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
        let mut dedup_map = BoundedDedupMap::for_memory_budget(options.max_memory_bytes);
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
                if is_delta {
                    delta_entry_sources.push(None);
                }
                continue;
            }

            // Incremental delta fast path: check full-file BLAKE3 reuse against base archive.
            if let Some(ref bctx) = base_delta {
                if item.size > 0 && bctx.sizes.contains(&item.size) {
                    let fh = hash_disk_file_blake3(&item.disk_path)?;
                    if let Some(&base_entry_idx) = bctx.by_hash.get(&fh) {
                        bytes_processed_atomic.fetch_add(item.size, Ordering::Relaxed);
                        dedup_saved_atomic.fetch_add(item.size, Ordering::Relaxed);
                        base_reused_bytes += item.size;
                        entries.push(FileEntry {
                            path: item.archive_path.clone(),
                            kind: EntryKind::File,
                            size: item.size,
                            unix_mode: item.unix_mode,
                            mtime_secs: item.mtime_secs,
                            symlink_target: None,
                            blake3: fh,
                            chunks: Vec::new(),
                        });
                        delta_entry_sources.push(Some(DeltaEntrySource::BaseFile {
                            base_entry_idx: base_entry_idx as u32,
                        }));
                        continue;
                    }
                }
            }

            // Incremental delta sub-file path: if modified file existed in base, index its FastCDC chunks!
            let (base_chunk_map, effective_cdc_cfg): (Option<HashMap<[u8; 32], ChunkRef>>, FastCdcConfig) =
                if let Some(ref mut bctx) = base_delta {
                    if let Some(&base_entry_idx) = bctx.by_path.get(&item.archive_path) {
                        let (cmap, cfg) = bctx.index_file_chunks(base_entry_idx)?;
                        (Some(cmap), cfg)
                    } else {
                        (None, cdc_cfg)
                    }
                } else {
                    (None, cdc_cfg)
                };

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
            let mut delta_chunks: Vec<DeltaChunkRef> = Vec::new();
            let mut chunker = StreamingFastCdc::new(
                BufReader::with_capacity(256 * 1024, file),
                effective_cdc_cfg,
            );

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

                // Check sub-file base chunk reuse first!
                if let Some(ref bmap) = base_chunk_map {
                    if let Some(&base_cref) = bmap.get(&chunk.hash) {
                        dedup_saved_atomic.fetch_add(clen, Ordering::Relaxed);
                        base_reused_bytes += clen;
                        delta_chunks.push(DeltaChunkRef::Base(base_cref));
                        continue;
                    }
                }

                if options.enable_dedup {
                    if let Some(&existing_ref) = dedup_map.get(&chunk.hash) {
                        dedup_saved_atomic.fetch_add(clen, Ordering::Relaxed);
                        if is_delta {
                            delta_chunks.push(DeltaChunkRef::Local(existing_ref));
                        } else {
                            file_chunks.push(existing_ref);
                        }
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
                if is_delta {
                    delta_chunks.push(DeltaChunkRef::Local(cref));
                } else {
                    file_chunks.push(cref);
                }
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
            if is_delta {
                delta_entry_sources.push(Some(DeltaEntrySource::Chunks(delta_chunks)));
            }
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

        let raw_footer = if let Some(ref bctx) = base_delta {
            let delta_footer = DeltaArchiveFooter {
                base_merkle_root: bctx.base_merkle_root(),
                base_hint_name: bctx.base_hint_name.clone(),
                base_reused_bytes,
                entry_sources: delta_entry_sources.clone(),
                index,
            };
            bincode::serialize(&delta_footer)?
        } else {
            bincode::serialize(&index)?
        };
        let comp_footer = crate::codecs::zstd_codec::compress(&raw_footer, 6)?;
        let footer_payload = if let Some(c) = &cipher_arc {
            c.encrypt_footer(&comp_footer)?
        } else {
            comp_footer
        };
        let footer_blake3 = *blake3::hash(&footer_payload).as_bytes();
        let footer_len = footer_payload.len() as u64;

        final_writer.write_all(&footer_payload)?;
        let mut cur_off = footer_offset + footer_len;
        let mut ecc_tot_final = ecc_tot;

        if footer_ecc_enabled {
            let footer_ecc_pct = options.ecc_percent.max(10);
            let (footer_parity, mut footer_ecc_rec) = encode_ecc(&footer_payload, footer_ecc_pct)?;
            footer_ecc_rec.parity_offset = cur_off;
            final_writer.write_all(&footer_parity)?;
            cur_off += footer_parity.len() as u64;
            ecc_tot_final += footer_parity.len() as u64;

            let recovery_meta = FooterRecoveryMeta {
                header_bytes,
                crypto_header_bytes: crypto_header_bytes.map(|b| b.to_vec()),
                footer_ecc: footer_ecc_rec,
            };
            let meta_raw = bincode::serialize(&recovery_meta)?;
            let meta_hash = *blake3::hash(&meta_raw).as_bytes();
            let mut meta_block = Vec::with_capacity(meta_raw.len() + 32);
            meta_block.extend_from_slice(&meta_raw);
            meta_block.extend_from_slice(&meta_hash);

            let meta_offset = cur_off;
            let meta_len = meta_block.len() as u64;
            // Write 2 redundant BLAKE3-verified copies of FooterRecoveryMeta.
            final_writer.write_all(&meta_block)?;
            final_writer.write_all(&meta_block)?;
            ecc_tot_final += meta_len * 2;

            let trailer_v2 = PboyTrailerV2 {
                footer_offset,
                footer_len,
                footer_blake3,
                meta_offset,
                meta_len,
                header_version: header.version,
                header_flags: header.flags,
                profile: header.profile,
                ecc_percent: header.ecc_percent,
            };
            let trl_bytes = trailer_v2.to_bytes();
            for _ in 0..TRAILER_V2_COPIES {
                final_writer.write_all(&trl_bytes)?;
            }
            ecc_tot_final += (TRAILER_V2_SIZE * (TRAILER_V2_COPIES - 1)) as u64;
        } else if use_v2 {
            let trailer_v2 = PboyTrailerV2 {
                footer_offset,
                footer_len,
                footer_blake3,
                meta_offset: 0,
                meta_len: 0,
                header_version: header.version,
                header_flags: header.flags,
                profile: header.profile,
                ecc_percent: header.ecc_percent,
            };
            final_writer.write_all(&trailer_v2.to_bytes())?;
        } else {
            let trailer = PboyTrailer {
                footer_offset,
                footer_len,
                footer_blake3,
            };
            final_writer.write_all(&trailer.to_bytes())?;
        }
        final_writer.flush()?;
        final_writer.into_inner().map_err(|e| e.into_error())?.sync_all()?;

        superblock_records = records;
        codec_usage = codecs;
        transform_usage = transforms;
        total_compressed_payload_bytes = comp_tot;
        total_ecc_bytes = ecc_tot_final;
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
        let deep_verify = options.profile == crate::profile::Profile::Extreme;
        let report = crate::format::reader::verify_pboy_deep(
            output_path,
            options.password.as_deref(),
            deep_verify,
            reporter,
            cancel,
        )?;
        if !report.is_healthy() {
            return Err(PackboyError::ChecksumMismatch(
                if deep_verify {
                    "post-write deep decode + BLAKE3 verification failed"
                } else {
                    "post-write BLAKE3 verification failed"
                }
                .into(),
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
        encrypted,
        codec_usage,
        transform_usage,
        volume_paths: Vec::new(),
        base_reused_bytes,
    })
}

fn temp_part_path(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".part");
    PathBuf::from(os)
}

#[allow(dead_code)]
fn _assert_read_trait<R: Read>(_r: R) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_dedup_map_enforces_cap_and_evicts_oldest() {
        let mut map = BoundedDedupMap::with_max_entries(3);
        let h = |v: u8| [v; 32];
        let r = |id: u32| ChunkRef {
            superblock_id: id,
            offset: 0,
            len: 64,
        };

        map.insert(h(1), r(1));
        map.insert(h(2), r(2));
        map.insert(h(3), r(3));
        assert_eq!(map.len(), 3);
        assert!(map.get(&h(1)).is_some());

        // Inserting 4th entry evicts h(1) and keeps memory strictly capped at 3.
        map.insert(h(4), r(4));
        assert_eq!(map.len(), 3);
        assert!(map.get(&h(1)).is_none());
        assert!(map.get(&h(2)).is_some());
        assert!(map.get(&h(4)).is_some());
    }
}
