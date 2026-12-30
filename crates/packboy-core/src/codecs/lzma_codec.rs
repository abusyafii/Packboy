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
