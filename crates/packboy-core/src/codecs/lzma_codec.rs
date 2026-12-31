use crate::error::{PackboyError, Result};
use lzma_rust2::{LZMA2Options, LZMA2Reader, LZMA2Writer};
use std::io::{Read, Write};

pub fn compress(input: &[u8], preset: u32) -> Result<Vec<u8>> {
    let opts = LZMA2Options::with_preset(preset);
    let mut writer = LZMA2Writer::new(Vec::with_capacity(input.len() / 3 + 64), opts);
    writer.write_all(input).map_err(|e| PackboyError::Codec {
        codec: "LZMA2",
        message: e.to_string(),
    })?;
    writer.finish().map_err(|e| PackboyError::Codec {
        codec: "LZMA2",
        message: e.to_string(),
    })
}

pub fn decompress(input: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    // 16 MiB dictionary covers presets 0..=7 safely.
    let dict_size = LZMA2Options::with_preset(7).lzma_options.dict_size;
    let mut reader = LZMA2Reader::new(input, dict_size, None);
    let mut out = Vec::with_capacity(expected_len);
    reader
        .read_to_end(&mut out)
        .map_err(|e| PackboyError::Codec {
            codec: "LZMA2",
            message: e.to_string(),
        })?;
    Ok(out)
}

/// Adaptive dictionary size for `CodecId::Lzma2Extreme`:
/// scales smoothly from 4 MiB up to 64 MiB based on the exact transformed block length,
/// guaranteeing encoder and decoder agree on `dict_size` without wasting RAM on small blocks.
#[inline]
fn extreme_dict_size(len: usize) -> u32 {
    let pow2 = len.max(1).next_power_of_two();
    pow2.clamp(4 * 1024 * 1024, 64 * 1024 * 1024) as u32
}

/// Extreme LZMA2 preset 9 with up to 64 MiB dictionary for maximum long-range matching.
pub fn compress_extreme(input: &[u8]) -> Result<Vec<u8>> {
    let mut opts = LZMA2Options::with_preset(9);
    opts.lzma_options.dict_size = extreme_dict_size(input.len());
    let mut writer = LZMA2Writer::new(Vec::with_capacity(input.len() / 4 + 64), opts);
    writer.write_all(input).map_err(|e| PackboyError::Codec {
        codec: "LZMA2-Extreme",
        message: e.to_string(),
    })?;
    writer.finish().map_err(|e| PackboyError::Codec {
        codec: "LZMA2-Extreme",
        message: e.to_string(),
    })
}

pub fn decompress_extreme(input: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    let dict_size = extreme_dict_size(expected_len);
    let mut reader = LZMA2Reader::new(input, dict_size, None);
    let mut out = Vec::with_capacity(expected_len);
    reader
        .read_to_end(&mut out)
        .map_err(|e| PackboyError::Codec {
            codec: "LZMA2-Extreme",
            message: e.to_string(),
        })?;
    Ok(out)
}
