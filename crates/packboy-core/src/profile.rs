use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};

/// Compression profile controlling the speed-vs-ratio trade-off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum Profile {
    /// Maximum speed: FastCDC dedup + Zstd level 3 with long-distance matching.
    Fast,
    /// Best everyday trade-off: FastCDC dedup + lightweight pre-conditioning + adaptive Zstd/Brotli.
    #[default]
    Balanced,
    /// High compression ratio: Full pre-conditioning + adaptive LZMA2 / Brotli-11.
    High,
    /// Maximum lossless density: Global dedup + verified pre-conditioning + multi-engine race
    /// including Packboy's pure-Rust CM-Singularity logistic context-mixing engine.
    Ultra,
    /// Extreme lossless density: 16 MiB superblocks + Columnar CSV / LZP pre-conditioners +
    /// parallel tournament (LZMA2-64M, Brotli-16M, Zstd-22 LDM, BWT-Range, 14-model Singularity-X)
    /// with automatic deep post-write decode verification.
    Extreme,
}

impl Profile {
    pub const ALL: [Profile; 5] = [
        Profile::Fast,
        Profile::Balanced,
        Profile::High,
        Profile::Ultra,
        Profile::Extreme,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Profile::Fast => "Fast",
            Profile::Balanced => "Balanced",
            Profile::High => "High",
            Profile::Ultra => "Ultra",
            Profile::Extreme => "Extreme",
        }
    }

    pub fn subtitle(self) -> &'static str {
        match self {
            Profile::Fast => "High-speed streaming Zstd + global FastCDC dedup",
            Profile::Balanced => "Adaptive Zstd/Brotli + binary & numeric pre-conditioning",
            Profile::High => "Solid LZMA2 & Brotli-11 + full semantic pre-conditioning",
            Profile::Ultra => "Multi-engine race (LZMA2 vs Brotli vs CM-Singularity) + Deflate precomp",
            Profile::Extreme => "16 MiB superblocks + Columnar/LZP + BWT-Range + LZMA2-64M + 14-model Singularity-X",
        }
    }

    /// Target uncompressed superblock size in bytes for bounded memory streaming.
    pub fn superblock_size(self) -> usize {
        match self {
            Profile::Fast => 2 * 1024 * 1024,      // 2 MiB
            Profile::Balanced => 4 * 1024 * 1024,  // 4 MiB
            Profile::High => 8 * 1024 * 1024,      // 8 MiB
            Profile::Ultra => 2 * 1024 * 1024,     // 2 MiB (keeps CM-Singularity fast & parallel)
            Profile::Extreme => 16 * 1024 * 1024,  // 16 MiB superblocks for extreme long-range density
        }
    }

    /// Approximate peak RAM footprint per concurrent compression worker thread.
    /// Used to bound concurrency inside `--max-mem-mb` even on multi-GB files.
    pub fn worker_memory_estimate(self) -> usize {
        match self {
            Profile::Fast => self.superblock_size() * 3,
            Profile::Balanced => self.superblock_size() * 3,
            Profile::High => self.superblock_size() * 4,
            Profile::Ultra => 64 * 1024 * 1024,
            Profile::Extreme => 192 * 1024 * 1024,
        }
    }

    pub fn enable_deflate_precomp(self) -> bool {
        matches!(self, Profile::High | Profile::Ultra | Profile::Extreme)
    }

    pub fn enable_preconditioning(self) -> bool {
        !matches!(self, Profile::Fast)
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Supported archive container formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum ArchiveFormat {
    /// Native Packboy container: global dedup, multi-engine, seekable footer, BLAKE3, optional ECC.
    #[default]
    Pboy,
    /// Standard Zstandard-compressed tar archive (.tar.zst).
    TarZst,
    /// Standard Gzip-compressed tar archive (.tar.gz / .tgz).
    TarGz,
    /// Standard XZ/LZMA2-compressed tar archive (.tar.xz / .txz).
    TarXz,
    /// Standard ZIP archive (.zip).
    Zip,
}

impl ArchiveFormat {
    pub const ALL: [ArchiveFormat; 5] = [
        ArchiveFormat::Pboy,
        ArchiveFormat::TarZst,
        ArchiveFormat::TarGz,
        ArchiveFormat::TarXz,
        ArchiveFormat::Zip,
    ];

    pub fn extension(self) -> &'static str {
        match self {
            ArchiveFormat::Pboy => "pboy",
            ArchiveFormat::TarZst => "tar.zst",
            ArchiveFormat::TarGz => "tar.gz",
            ArchiveFormat::TarXz => "tar.xz",
            ArchiveFormat::Zip => "zip",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ArchiveFormat::Pboy => ".pboy (Packboy Native)",
            ArchiveFormat::TarZst => ".tar.zst (Zstandard)",
            ArchiveFormat::TarGz => ".tar.gz (Gzip)",
            ArchiveFormat::TarXz => ".tar.xz (XZ/LZMA2)",
            ArchiveFormat::Zip => ".zip (Universal)",
        }
    }

    pub fn from_path(path: &Path) -> Option<Self> {
        let raw_name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
        // Strip multi-volume suffix like `.part001` so split archives resolve their underlying format.
        let name = strip_split_suffix(&raw_name).unwrap_or(&raw_name);
        if name.ends_with(".pboy") {
            Some(ArchiveFormat::Pboy)
        } else if name.ends_with(".tar.zst") || name.ends_with(".tzst") {
            Some(ArchiveFormat::TarZst)
        } else if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
            Some(ArchiveFormat::TarGz)
        } else if name.ends_with(".tar.xz") || name.ends_with(".txz") {
            Some(ArchiveFormat::TarXz)
        } else if name.ends_with(".zip") {
            Some(ArchiveFormat::Zip)
        } else {
            None
        }
    }
}

fn strip_split_suffix(name: &str) -> Option<&str> {
    let idx = name.rfind(".part")?;
    let digits = &name[idx + 5..];
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        Some(&name[..idx])
    } else {
        None
    }
}

impl fmt::Display for ArchiveFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.extension())
    }
}

/// Policy controlling how extraction handles files that already exist at the destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum OverwritePolicy {
    /// Overwrite existing files silently (default).
    #[default]
    Overwrite,
    /// Skip extracting any file that already exists at the destination.
    Skip,
    /// Keep both files by renaming the extracted file (e.g. `report (1).pdf`).
    Rename,
}

impl OverwritePolicy {
    pub const ALL: [OverwritePolicy; 3] = [
        OverwritePolicy::Overwrite,
        OverwritePolicy::Skip,
        OverwritePolicy::Rename,
    ];

    pub fn label(self) -> &'static str {
        match self {
            OverwritePolicy::Overwrite => "Overwrite",
            OverwritePolicy::Skip => "Skip",
            OverwritePolicy::Rename => "Rename",
        }
    }
}

/// Options configuring an extraction job.
#[derive(Clone, Default)]
pub struct ExtractOptions {
    /// Extract only entries matching this path or substring (seekable on `.pboy`).
    pub only_filter: Option<String>,
    /// Explicit set of archive entry paths (files or folders) selected for extraction.
    /// When non-empty, takes precedence over `only_filter`.
    pub selected_paths: Vec<String>,
    /// Optional password for encrypted `.pboy` archives.
    pub password: Option<String>,
    /// How to handle destination files that already exist.
    pub overwrite: OverwritePolicy,
    /// Number of parallel worker threads for `.pboy` superblock decoding (0 = auto).
    pub threads: usize,
    /// Base `.pboy` archive path required when extracting an incremental delta `.pboy` snapshot.
    pub base_archive: Option<PathBuf>,
    /// Optional password for the base `.pboy` archive (defaults to `password` when omitted).
    pub base_password: Option<String>,
}

impl ExtractOptions {
    pub fn effective_threads(&self) -> usize {
        if self.threads == 0 {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        } else {
            self.threads.max(1)
        }
    }

    /// Returns `true` if an archive entry with normalized path `entry_path` should be extracted.
    pub fn matches_entry_path(&self, entry_path: &str) -> bool {
        if !self.selected_paths.is_empty() {
            return self.selected_paths.iter().any(|sel| {
                let s = sel.trim_end_matches('/');
                entry_path == s
                    || entry_path
                        .strip_prefix(s)
                        .is_some_and(|rest| rest.starts_with('/'))
            });
        }
        match self.only_filter.as_deref() {
            None => true,
            Some(f) => {
                entry_path == f
                    || entry_path.starts_with(&format!("{f}/"))
                    || entry_path.contains(f)
            }
        }
    }
}

impl fmt::Debug for ExtractOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtractOptions")
            .field("only_filter", &self.only_filter)
            .field("selected_paths_len", &self.selected_paths.len())
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("overwrite", &self.overwrite)
            .field("threads", &self.threads)
            .finish()
    }
}

/// Options configuring a compression job.
#[derive(Clone)]
pub struct CompressOptions {
    pub profile: Profile,
    pub format: ArchiveFormat,
    /// Reed-Solomon ECC parity overhead percentage (0 = disabled, typical = 5, max = 25).
    pub ecc_percent: u8,
    /// Number of worker threads (0 = auto-detect available CPU cores).
    pub threads: usize,
    /// Soft memory cap in bytes for bounded streaming buffers.
    pub max_memory_bytes: usize,
    /// Automatically verify the generated archive with BLAKE3 after writing.
    pub verify_after_write: bool,
    /// Enable global FastCDC deduplication (always true for .pboy unless explicitly disabled).
    pub enable_dedup: bool,
    /// Optional password for authenticated encryption (Argon2id + XChaCha20-Poly1305, `.pboy` only).
    pub password: Option<String>,
    /// Glob patterns to exclude during directory traversal (e.g. `target/`, `*.tmp`, `node_modules`).
    pub exclude_patterns: Vec<String>,
    /// Respect `.gitignore` files inside input directories.
    pub respect_gitignore: bool,
    /// Optional maximum volume size in bytes for splitting output into `.part001`, `.part002`, ...
    pub split_volume_bytes: Option<u64>,
    /// Optional base `.pboy` archive for creating an incremental delta snapshot (`.pboy` only).
    pub base_archive: Option<PathBuf>,
    /// Optional password for reading `base_archive` if encrypted (falls back to `password`).
    pub base_password: Option<String>,
}

impl fmt::Debug for CompressOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompressOptions")
            .field("profile", &self.profile)
            .field("format", &self.format)
            .field("ecc_percent", &self.ecc_percent)
            .field("threads", &self.threads)
            .field("max_memory_bytes", &self.max_memory_bytes)
            .field("verify_after_write", &self.verify_after_write)
            .field("enable_dedup", &self.enable_dedup)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("exclude_patterns", &self.exclude_patterns)
            .field("respect_gitignore", &self.respect_gitignore)
            .field("split_volume_bytes", &self.split_volume_bytes)
            .field("base_archive", &self.base_archive)
            .finish()
    }
}

impl Default for CompressOptions {
    fn default() -> Self {
        Self {
            profile: Profile::Balanced,
            format: ArchiveFormat::Pboy,
            ecc_percent: 0,
            threads: 0,
            max_memory_bytes: 512 * 1024 * 1024, // 512 MiB
            verify_after_write: true,
            enable_dedup: true,
            password: None,
            exclude_patterns: Vec::new(),
            respect_gitignore: false,
            split_volume_bytes: None,
            base_archive: None,
            base_password: None,
        }
    }
}

impl CompressOptions {
    pub fn effective_threads(&self) -> usize {
        if self.threads == 0 {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        } else {
            self.threads.max(1)
        }
    }
}
