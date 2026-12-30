pub mod brotli_codec;
pub mod cm;
pub mod lzma_codec;
pub mod zstd_codec;

use crate::error::{PackboyError, Result};
use crate::precond::{
    analyze_block, apply_preconditioning, revert_preconditioning, ContentClass, TransformKind,
};
use crate::profile::Profile;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

/// Identifier of the lossless compression engine stored per superblock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum CodecId {
    Store = 0,
    Zstd = 1,
    Brotli = 2,
    Lzma2 = 3,
    CmSingularity = 4,
}

impl CodecId {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Store),
            1 => Some(Self::Zstd),
            2 => Some(Self::Brotli),
            3 => Some(Self::Lzma2),
            4 => Some(Self::CmSingularity),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            CodecId::Store => "Store",
            CodecId::Zstd => "Zstd",
            CodecId::Brotli => "Brotli",
            CodecId::Lzma2 => "LZMA2",
            CodecId::CmSingularity => "CM-Singularity",
        }
    }
}

/// Result of compressing one superblock through Packboy's Hyper-Adaptive Engine.
#[derive(Debug, Clone)]
pub struct CompressedSuperblock {
    pub codec: CodecId,
    pub transform: TransformKind,
    /// Original raw superblock length before pre-conditioning.
    pub raw_len: u32,
    /// Length after pre-conditioning (input to the entropy codec).
    pub transformed_len: u32,
    /// Final compressed payload bytes.
    pub payload: Vec<u8>,
    pub raw_blake3: [u8; 32],
    pub comp_blake3: [u8; 32],
}

/// Compresses a superblock using Packboy's Hyper-Adaptive Engine (PHAE).
///
/// Guarantees:
/// - Never expands incompressible data (automatic fallback to `CodecId::Store`).
/// - Applies reversible pre-conditioning when beneficial.
/// - In `Profile::Ultra`, races multiple engines (including `CM-Singularity`) and picks the
///   strictly smallest lossless output!
pub fn compress_superblock(raw: &[u8], profile: Profile) -> Result<CompressedSuperblock> {
    let raw_blake3 = *blake3::hash(raw).as_bytes();
    let raw_len = raw.len() as u32;

    if raw.is_empty() {
        return Ok(CompressedSuperblock {
            codec: CodecId::Store,
            transform: TransformKind::None,
            raw_len: 0,
            transformed_len: 0,
            payload: Vec::new(),
            raw_blake3,
            comp_blake3: raw_blake3,
        });
    }

    let analysis = analyze_block(raw);

    // Fast entropy bypass for already-encrypted / random data (unless Ultra wants to inspect containers).
    if analysis.class == ContentClass::HighEntropy && !profile.enable_deflate_precomp() {
        return Ok(CompressedSuperblock {
            codec: CodecId::Store,
            transform: TransformKind::None,
            raw_len,
            transformed_len: raw_len,
            payload: raw.to_vec(),
            raw_blake3,
            comp_blake3: raw_blake3,
        });
    }

    // Apply reversible semantic pre-conditioning.
    let (transform, prepared) = apply_preconditioning(raw, &analysis, profile);
    let transformed_len = prepared.len() as u32;

    // If pre-conditioning yielded nothing and block is genuinely high-entropy, store raw directly.
    if transform == TransformKind::None && analysis.class == ContentClass::HighEntropy {
        return Ok(CompressedSuperblock {
            codec: CodecId::Store,
            transform: TransformKind::None,
            raw_len,
            transformed_len: raw_len,
            payload: raw.to_vec(),
            raw_blake3,
            comp_blake3: raw_blake3,
        });
    }

    let (best_codec, best_payload) = match profile {
        Profile::Fast => {
            let out = zstd_codec::compress(&prepared, 3)?;
            (CodecId::Zstd, out)
        }
        Profile::Balanced => match analysis.class {
            ContentClass::Text => {
                let out = brotli_codec::compress(&prepared, 6)?;
                (CodecId::Brotli, out)
            }
            _ => {
                let out = zstd_codec::compress(&prepared, 15)?;
                (CodecId::Zstd, out)
            }
        },
        Profile::High => match analysis.class {
            ContentClass::Text => {
                let out = brotli_codec::compress(&prepared, 11)?;
                (CodecId::Brotli, out)
            }
            _ => {
                let out = lzma_codec::compress(&prepared, 6)?;
                (CodecId::Lzma2, out)
            }
        },
        Profile::Ultra => race_ultra_engines(&prepared, analysis.class)?,
    };

    // Strict non-expansion invariant: never store a compressed payload >= original raw bytes.
    if best_payload.len() >= raw.len() {
        return Ok(CompressedSuperblock {
            codec: CodecId::Store,
            transform: TransformKind::None,
            raw_len,
            transformed_len: raw_len,
            payload: raw.to_vec(),
            raw_blake3,
            comp_blake3: raw_blake3,
        });
    }

    let comp_blake3 = *blake3::hash(&best_payload).as_bytes();
    Ok(CompressedSuperblock {
        codec: best_codec,
        transform,
        raw_len,
        transformed_len,
        payload: best_payload,
        raw_blake3,
        comp_blake3,
    })
}

/// Races Zstd-19, Brotli-11, LZMA2, and Packboy's pure-Rust CM-Singularity in parallel,
/// returning the strictly smallest lossless representation!
fn race_ultra_engines(data: &[u8], class: ContentClass) -> Result<(CodecId, Vec<u8>)> {
    let mut candidates: Vec<CodecId> = vec![CodecId::Lzma2, CodecId::Brotli, CodecId::Zstd];
    // CM-Singularity shines on text, code, structured binaries, and preconditioned streams up to 4 MiB.
    if data.len() <= 4 * 1024 * 1024 && class != ContentClass::HighEntropy {
        candidates.push(CodecId::CmSingularity);
    }

    let results: Vec<(CodecId, Result<Vec<u8>>)> = candidates
        .into_par_iter()
        .map(|codec| {
            let res = match codec {
                CodecId::Zstd => zstd_codec::compress(data, 19),
                CodecId::Brotli => brotli_codec::compress(data, 11),
                CodecId::Lzma2 => lzma_codec::compress(data, 7),
                CodecId::CmSingularity => cm::compress(data),
                CodecId::Store => Ok(data.to_vec()),
            };
            (codec, res)
        })
        .collect();

    let mut best: Option<(CodecId, Vec<u8>)> = None;
    for (codec, res) in results {
        if let Ok(bytes) = res {
            let is_better = match &best {
                None => true,
                Some((_, prev)) => bytes.len() < prev.len(),
            };
            if is_better {
                best = Some((codec, bytes));
            }
        }
    }

    best.ok_or_else(|| PackboyError::Codec {
        codec: "UltraRacer",
        message: "all candidate codecs failed".into(),
    })
}

/// Decompresses a superblock, reverses its pre-conditioning transform, and verifies BLAKE3 hashes.
pub fn decompress_superblock(
    codec: CodecId,
    transform: TransformKind,
    payload: &[u8],
    transformed_len: usize,
    expected_raw_len: usize,
    expected_comp_blake3: &[u8; 32],
    expected_raw_blake3: &[u8; 32],
) -> Result<Vec<u8>> {
    // 1. Verify compressed payload hash before feeding to decoder.
    let actual_comp_hash = *blake3::hash(payload).as_bytes();
    if &actual_comp_hash != expected_comp_blake3 {
        return Err(PackboyError::ChecksumMismatch(
            "compressed superblock payload BLAKE3 mismatch".into(),
        ));
    }

    decompress_superblock_plaintext(
        codec,
        transform,
        payload,
        transformed_len,
        expected_raw_len,
        expected_raw_blake3,
    )
}

/// Decompresses an already-authenticated (decrypted) compressed superblock payload, reverses its
/// pre-conditioning transform, and verifies its uncompressed BLAKE3 hash.
pub fn decompress_superblock_plaintext(
    codec: CodecId,
    transform: TransformKind,
    payload: &[u8],
    transformed_len: usize,
    expected_raw_len: usize,
    expected_raw_blake3: &[u8; 32],
) -> Result<Vec<u8>> {
    // 2. Decode entropy stream.
    let decoded = match codec {
        CodecId::Store => payload.to_vec(),
        CodecId::Zstd => zstd_codec::decompress(payload)?,
        CodecId::Brotli => brotli_codec::decompress(payload, transformed_len)?,
        CodecId::Lzma2 => lzma_codec::decompress(payload, transformed_len)?,
        CodecId::CmSingularity => cm::decompress(payload, transformed_len)?,
    };

    if decoded.len() != transformed_len {
        return Err(PackboyError::ChecksumMismatch(format!(
            "decoded length mismatch: expected {transformed_len}, got {}",
            decoded.len()
        )));
    }

    // 3. Revert semantic pre-conditioning.
    let raw = revert_preconditioning(transform, &decoded)?;

    if raw.len() != expected_raw_len {
        return Err(PackboyError::ChecksumMismatch(format!(
            "restored raw length mismatch: expected {expected_raw_len}, got {}",
            raw.len()
        )));
    }

    // 4. Verify end-to-end uncompressed BLAKE3 hash.
    let actual_raw_hash = *blake3::hash(&raw).as_bytes();
    if &actual_raw_hash != expected_raw_blake3 {
        return Err(PackboyError::ChecksumMismatch(
            "decompressed superblock raw BLAKE3 mismatch".into(),
        ));
    }

    Ok(raw)
}
