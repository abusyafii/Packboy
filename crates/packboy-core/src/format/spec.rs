use crate::codecs::CodecId;
use crate::integrity::ecc::EccRecord;
use crate::precond::TransformKind;
use crate::profile::Profile;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const HEADER_MAGIC: &[u8; 8] = b"PBOY\x00\x01\x00\x00";
pub const TRAILER_MAGIC: &[u8; 8] = b"YOBP\x00\x01\x00\x00";
pub const FORMAT_VERSION: u16 = 1;
pub const HEADER_SIZE: usize = 32;
pub const TRAILER_SIZE: usize = 56;

pub const FLAG_ECC_ENABLED: u16 = 1 << 0;
pub const FLAG_DEDUP_ENABLED: u16 = 1 << 1;

#[derive(Debug, Clone, Copy)]
pub struct PboyHeader {
    pub version: u16,
    pub flags: u16,
    pub profile: Profile,
    pub ecc_percent: u8,
}

impl PboyHeader {
    pub fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        let mut buf = [0u8; HEADER_SIZE];
        buf[0..8].copy_from_slice(HEADER_MAGIC);
        buf[8..10].copy_from_slice(&self.version.to_le_bytes());
        buf[10..12].copy_from_slice(&self.flags.to_le_bytes());
        buf[12] = match self.profile {
            Profile::Fast => 0,
            Profile::Balanced => 1,
            Profile::High => 2,
            Profile::Ultra => 3,
        };
        buf[13] = self.ecc_percent;
        buf
    }

    pub fn from_bytes(buf: &[u8; HEADER_SIZE]) -> Option<Self> {
        if &buf[0..8] != HEADER_MAGIC {
            return None;
        }
        let version = u16::from_le_bytes([buf[8], buf[9]]);
        let flags = u16::from_le_bytes([buf[10], buf[11]]);
        let profile = match buf[12] {
            0 => Profile::Fast,
            1 => Profile::Balanced,
            2 => Profile::High,
            3 => Profile::Ultra,
            _ => Profile::Balanced,
        };
        let ecc_percent = buf[13];
        Some(Self {
            version,
            flags,
            profile,
            ecc_percent,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PboyTrailer {
    pub footer_offset: u64,
    pub footer_len: u64,
    pub footer_blake3: [u8; 32],
}

impl PboyTrailer {
    pub fn to_bytes(&self) -> [u8; TRAILER_SIZE] {
        let mut buf = [0u8; TRAILER_SIZE];
        buf[0..8].copy_from_slice(&self.footer_offset.to_le_bytes());
        buf[8..16].copy_from_slice(&self.footer_len.to_le_bytes());
        buf[16..48].copy_from_slice(&self.footer_blake3);
        buf[48..56].copy_from_slice(TRAILER_MAGIC);
        buf
    }

    pub fn from_bytes(buf: &[u8; TRAILER_SIZE]) -> Option<Self> {
        if &buf[48..56] != TRAILER_MAGIC {
            return None;
        }
        let footer_offset = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        let footer_len = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let mut footer_blake3 = [0u8; 32];
        footer_blake3.copy_from_slice(&buf[16..48]);
        Some(Self {
            footer_offset,
            footer_len,
            footer_blake3,
        })
    }
}

/// Reference to a slice inside a compressed superblock (enables global dedup & random access).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ChunkRef {
    pub superblock_id: u32,
    pub offset: u32,
    pub len: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
}

/// Metadata for a single file, directory, or symlink stored inside `.pboy`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    /// Portable forward-slash relative path inside the archive.
    pub path: String,
    pub kind: EntryKind,
    pub size: u64,
    pub unix_mode: u32,
    pub mtime_secs: i64,
    pub symlink_target: Option<String>,
    pub blake3: [u8; 32],
    pub chunks: Vec<ChunkRef>,
}

/// Metadata for a single compressed superblock in the `.pboy` stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuperblockRecord {
    pub id: u32,
    pub payload_offset: u64,
    pub comp_len: u32,
    pub raw_len: u32,
    pub transformed_len: u32,
    pub codec: CodecId,
    pub transform: TransformKind,
    pub raw_blake3: [u8; 32],
    pub comp_blake3: [u8; 32],
    pub ecc: Option<EccRecord>,
}

/// Aggregate archive telemetry stored in the seekable footer.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArchiveStats {
    pub total_raw_bytes: u64,
    pub total_unique_bytes: u64,
    pub dedup_saved_bytes: u64,
    pub total_compressed_payload_bytes: u64,
    pub total_ecc_bytes: u64,
    pub chunks_total: u64,
    pub chunks_unique: u64,
    pub codec_usage: BTreeMap<String, u64>,
    pub transform_usage: BTreeMap<String, u64>,
    pub merkle_root: [u8; 32],
}

/// Complete seekable archive index written (Zstd-compressed) at the end of `.pboy`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveIndex {
    pub profile: Profile,
    pub ecc_percent: u8,
    pub created_unix_secs: i64,
    pub entries: Vec<FileEntry>,
    pub superblocks: Vec<SuperblockRecord>,
    pub stats: ArchiveStats,
}

/// Summary returned to CLI / GUI after a compression job finishes.
#[derive(Debug, Clone)]
pub struct CompressionSummary {
    pub output_path: std::path::PathBuf,
    pub original_bytes: u64,
    pub compressed_bytes: u64,
    pub dedup_saved_bytes: u64,
    pub ecc_bytes: u64,
    pub file_count: usize,
    pub superblock_count: usize,
    pub elapsed_ms: u64,
    pub verified: bool,
    pub codec_usage: BTreeMap<String, u64>,
    pub transform_usage: BTreeMap<String, u64>,
}

impl CompressionSummary {
    pub fn ratio(&self) -> f64 {
        if self.compressed_bytes == 0 {
            1.0
        } else {
            self.original_bytes as f64 / self.compressed_bytes as f64
        }
    }

    pub fn saved_percent(&self) -> f64 {
        if self.original_bytes == 0 {
            0.0
        } else {
            (1.0 - (self.compressed_bytes as f64 / self.original_bytes as f64)) * 100.0
        }
    }
}

/// Summary returned after verifying or repairing an archive.
#[derive(Debug, Clone)]
pub struct IntegrityReport {
    pub total_superblocks: usize,
    pub healthy_superblocks: usize,
    pub corrupted_superblocks: usize,
    pub repaired_superblocks: usize,
    pub repaired_shards: usize,
    pub unrecoverable_superblocks: usize,
    pub footer_valid: bool,
    pub merkle_valid: bool,
    pub ecc_enabled: bool,
    pub details: Vec<String>,
}

impl IntegrityReport {
    pub fn is_healthy(&self) -> bool {
        self.footer_valid
            && self.merkle_valid
            && self.corrupted_superblocks == 0
            && self.unrecoverable_superblocks == 0
    }
}
