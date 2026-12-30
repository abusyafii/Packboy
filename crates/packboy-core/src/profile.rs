use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;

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
}

impl Profile {
    pub const ALL: [Profile; 4] = [
        Profile::Fast,
        Profile::Balanced,
        Profile::High,
        Profile::Ultra,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Profile::Fast => "Fast",
            Profile::Balanced => "Balanced",
            Profile::High => "High",
            Profile::Ultra => "Ultra",
        }
    }

    pub fn subtitle(self) -> &'static str {
        match self {
            Profile::Fast => "High-speed streaming Zstd + global FastCDC dedup",
            Profile::Balanced => "Adaptive Zstd/Brotli + binary & numeric pre-conditioning",
            Profile::High => "Solid LZMA2 & Brotli-11 + full semantic pre-conditioning",
            Profile::Ultra => "Multi-engine race (LZMA2 vs Brotli vs CM-Singularity) + Deflate precomp",
        }
    }

    /// Target uncompressed superblock size in bytes for bounded memory streaming.
    pub fn superblock_size(self) -> usize {
        match self {
            Profile::Fast => 2 * 1024 * 1024,     // 2 MiB
            Profile::Balanced => 4 * 1024 * 1024, // 4 MiB
            Profile::High => 8 * 1024 * 1024,     // 8 MiB
            Profile::Ultra => 2 * 1024 * 1024,    // 2 MiB (keeps CM-Singularity fast & parallel)
        }
    }

    pub fn enable_deflate_precomp(self) -> bool {
        matches!(self, Profile::High | Profile::Ultra)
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
    /// Standard ZIP archive (.zip).
    Zip,
}

impl ArchiveFormat {
    pub const ALL: [ArchiveFormat; 3] = [
        ArchiveFormat::Pboy,
        ArchiveFormat::TarZst,
        ArchiveFormat::Zip,
    ];

    pub fn extension(self) -> &'static str {
        match self {
            ArchiveFormat::Pboy => "pboy",
            ArchiveFormat::TarZst => "tar.zst",
            ArchiveFormat::Zip => "zip",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ArchiveFormat::Pboy => ".pboy (Packboy Native)",
            ArchiveFormat::TarZst => ".tar.zst (Standard)",
            ArchiveFormat::Zip => ".zip (Universal)",
        }
    }

    pub fn from_path(path: &Path) -> Option<Self> {
        let name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
        if name.ends_with(".pboy") {
            Some(ArchiveFormat::Pboy)
        } else if name.ends_with(".tar.zst") || name.ends_with(".tzst") {
            Some(ArchiveFormat::TarZst)
        } else if name.ends_with(".zip") {
            Some(ArchiveFormat::Zip)
        } else {
            None
        }
    }
}

impl fmt::Display for ArchiveFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.extension())
    }
}

/// Options configuring a compression job.
#[derive(Debug, Clone)]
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
