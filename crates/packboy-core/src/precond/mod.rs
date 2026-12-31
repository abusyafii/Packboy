pub mod bcj;
pub mod columnar;
pub mod deflate;
pub mod lzp;
pub mod shuffle;

use crate::error::Result;
use crate::profile::Profile;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Detected semantic class of a file or superblock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ContentClass {
    /// UTF-8 text, source code, JSON, CSV, XML, SQL, logs.
    Text,
    /// Executables / shared libraries (ELF, PE).
    Executable,
    /// Structured numeric / PCM / uncompressed media streams.
    StructuredNumeric,
    /// Embedded-DEFLATE containers (PNG, DOCX, XLSX, JAR, PDF, ZIP).
    DeflateContainer,
    /// General binary data.
    Binary,
    /// Already-encrypted or random high-entropy data (incompressible).
    HighEntropy,
}

impl ContentClass {
    pub fn label(self) -> &'static str {
        match self {
            ContentClass::Text => "Text/Code",
            ContentClass::Executable => "Executable",
            ContentClass::StructuredNumeric => "Numeric/Media",
            ContentClass::DeflateContainer => "Container",
            ContentClass::Binary => "Binary",
            ContentClass::HighEntropy => "High-Entropy",
        }
    }
}

/// Bitmask / identifier of the reversible pre-conditioning transform applied to a superblock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum TransformKind {
    None = 0,
    BcjX86 = 1,
    ShuffleDelta2 = 2,
    ShuffleDelta4 = 3,
    ShuffleDelta8 = 4,
    DeflatePrecomp = 5,
    BcjArm64 = 6,
    ColumnarCsv = 7,
    Lzp = 8,
}

impl TransformKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::BcjX86),
            2 => Some(Self::ShuffleDelta2),
            3 => Some(Self::ShuffleDelta4),
            4 => Some(Self::ShuffleDelta8),
            5 => Some(Self::DeflatePrecomp),
            6 => Some(Self::BcjArm64),
            7 => Some(Self::ColumnarCsv),
            8 => Some(Self::Lzp),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            TransformKind::None => "None",
            TransformKind::BcjX86 => "BCJ-x86",
            TransformKind::ShuffleDelta2 => "ShuffleDelta-2",
            TransformKind::ShuffleDelta4 => "ShuffleDelta-4",
            TransformKind::ShuffleDelta8 => "ShuffleDelta-8",
            TransformKind::DeflatePrecomp => "DeflatePrecomp",
            TransformKind::BcjArm64 => "BCJ-ARM64",
            TransformKind::ColumnarCsv => "ColumnarCsv",
            TransformKind::Lzp => "LZP",
        }
    }
}

/// Fast path-based content class hint used for Smart Solid Grouping before chunking.
pub fn classify_path_hint(path: &Path) -> ContentClass {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    match ext.as_str() {
        "txt" | "md" | "rs" | "c" | "h" | "cpp" | "hpp" | "py" | "js" | "ts" | "tsx" | "jsx"
        | "json" | "yaml" | "yml" | "toml" | "xml" | "html" | "css" | "sql" | "csv" | "tsv"
        | "log" | "sh" | "bash" | "go" | "java" | "kt" | "rb" | "php" | "ini" | "conf" => {
            ContentClass::Text
        }
        "so" | "elf" | "exe" | "dll" | "o" | "a" | "bin" => ContentClass::Executable,
        "wav" | "pcm" | "bmp" | "tga" | "raw" | "tif" | "tiff" | "npy" | "f32" | "f64" => {
            ContentClass::StructuredNumeric
        }
        "png" | "docx" | "xlsx" | "pptx" | "odt" | "ods" | "epub" | "jar" | "apk" | "pdf"
        | "zip" | "gz" => ContentClass::DeflateContainer,
        "mp4" | "mkv" | "webm" | "avi" | "mp3" | "opus" | "ogg" | "flac" | "jpg" | "jpeg"
        | "webp" | "avif" | "zst" | "xz" | "7z" | "pboy" | "gpg" | "age" | "enc" => {
            ContentClass::HighEntropy
        }
        _ => ContentClass::Binary,
    }
}

/// Detected executable instruction architecture for BCJ selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecArch {
    X86,
    Arm64,
}

/// Fast statistical analysis of a raw superblock.
#[derive(Debug, Clone, Copy)]
pub struct BlockAnalysis {
    pub class: ContentClass,
    pub entropy: f64,
    pub suggested_stride: Option<usize>,
    pub exec_arch: Option<ExecArch>,
}

pub fn analyze_block(data: &[u8]) -> BlockAnalysis {
    if data.is_empty() {
        return BlockAnalysis {
            class: ContentClass::Binary,
            entropy: 0.0,
            suggested_stride: None,
            exec_arch: None,
        };
    }

    let sample_len = data.len().min(64 * 1024);
    let sample = &data[..sample_len];
    let entropy = shuffle::shannon_entropy(sample);

    // Check UTF-8 text ratio on sample.
    let printable = sample
        .iter()
        .filter(|&&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7E).contains(&b))
        .count();
    let printable_ratio = printable as f64 / sample.len() as f64;

    if printable_ratio > 0.88 && entropy < 6.8 {
        return BlockAnalysis {
            class: ContentClass::Text,
            entropy,
            suggested_stride: None,
            exec_arch: None,
        };
    }

    if bcj::looks_like_x86_binary(sample) {
        return BlockAnalysis {
            class: ContentClass::Executable,
            entropy,
            suggested_stride: None,
            exec_arch: Some(ExecArch::X86),
        };
    }

    if bcj::looks_like_arm64_binary(sample) {
        return BlockAnalysis {
            class: ContentClass::Executable,
            entropy,
            suggested_stride: None,
            exec_arch: Some(ExecArch::Arm64),
        };
    }

    // Check PNG / ZIP / PDF magic for deflate precomp opportunity even if entropy looks high!
    let looks_container = sample.starts_with(&[0x89, b'P', b'N', b'G'])
        || sample.starts_with(&[0x50, 0x4B, 0x03, 0x04])
        || sample.starts_with(b"%PDF-");
    if looks_container {
        return BlockAnalysis {
            class: ContentClass::DeflateContainer,
            entropy,
            suggested_stride: None,
            exec_arch: None,
        };
    }

    // Check numeric stride structure BEFORE declaring high-entropy!
    let suggested_stride = shuffle::detect_best_stride(sample);
    if suggested_stride.is_some() {
        return BlockAnalysis {
            class: ContentClass::StructuredNumeric,
            entropy,
            suggested_stride,
            exec_arch: None,
        };
    }

    if entropy > 7.95 {
        return BlockAnalysis {
            class: ContentClass::HighEntropy,
            entropy,
            suggested_stride: None,
            exec_arch: None,
        };
    }

    BlockAnalysis {
        class: ContentClass::Binary,
        entropy,
        suggested_stride: None,
        exec_arch: None,
    }
}

/// Applies the most effective reversible pre-conditioning transform for a superblock.
pub fn apply_preconditioning(
    data: &[u8],
    analysis: &BlockAnalysis,
    profile: Profile,
) -> (TransformKind, Vec<u8>) {
    if !profile.enable_preconditioning() || data.len() < 512 {
        return (TransformKind::None, data.to_vec());
    }

    if profile.enable_deflate_precomp()
        && matches!(
            analysis.class,
            ContentClass::DeflateContainer | ContentClass::Binary | ContentClass::HighEntropy
        )
    {
        if let Some(unpacked) = deflate::forward_deflate_precomp(data) {
            return (TransformKind::DeflatePrecomp, unpacked);
        }
    }

    match analysis.class {
        ContentClass::Text => {
            if matches!(profile, Profile::High | Profile::Ultra | Profile::Extreme) {
                if let Some(col) = columnar::forward_columnar(data) {
                    return (TransformKind::ColumnarCsv, col);
                }
            }
            if profile == Profile::Extreme {
                if let Some(lzp_out) = lzp::forward_lzp(data) {
                    return (TransformKind::Lzp, lzp_out);
                }
            }
            (TransformKind::None, data.to_vec())
        }
        ContentClass::Executable => match analysis.exec_arch {
            Some(ExecArch::Arm64) => (TransformKind::BcjArm64, bcj::forward_bcj_arm64(data)),
            _ => (TransformKind::BcjX86, bcj::forward_bcj_x86(data)),
        },
        ContentClass::StructuredNumeric => match analysis.suggested_stride {
            Some(2) => (
                TransformKind::ShuffleDelta2,
                shuffle::forward_shuffle_delta(data, 2),
            ),
            Some(4) => (
                TransformKind::ShuffleDelta4,
                shuffle::forward_shuffle_delta(data, 4),
            ),
            Some(8) => (
                TransformKind::ShuffleDelta8,
                shuffle::forward_shuffle_delta(data, 8),
            ),
            _ => (TransformKind::None, data.to_vec()),
        },
        _ => (TransformKind::None, data.to_vec()),
    }
}

/// Reverts a pre-conditioning transform bit-for-bit.
pub fn revert_preconditioning(kind: TransformKind, data: &[u8]) -> Result<Vec<u8>> {
    match kind {
        TransformKind::None => Ok(data.to_vec()),
        TransformKind::BcjX86 => Ok(bcj::inverse_bcj_x86(data)),
        TransformKind::BcjArm64 => Ok(bcj::inverse_bcj_arm64(data)),
        TransformKind::ShuffleDelta2 => Ok(shuffle::inverse_shuffle_delta(data, 2)),
        TransformKind::ShuffleDelta4 => Ok(shuffle::inverse_shuffle_delta(data, 4)),
        TransformKind::ShuffleDelta8 => Ok(shuffle::inverse_shuffle_delta(data, 8)),
        TransformKind::DeflatePrecomp => deflate::inverse_deflate_precomp(data),
        TransformKind::ColumnarCsv => columnar::inverse_columnar(data),
        TransformKind::Lzp => lzp::inverse_lzp(data),
    }
}
