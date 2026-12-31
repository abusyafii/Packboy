use crate::error::{PackboyError, Result};
use std::io::{Read, Write};

pub fn compress(input: &[u8], quality: u32) -> Result<Vec<u8>> {
    compress_with_window(input, quality, 22)
}

/// Compresses with an explicit Brotli window size (`lgwin`, e.g. `22` = 4 MiB, `24` = 16 MiB).
pub fn compress_with_window(input: &[u8], quality: u32, lgwin: u32) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() / 3 + 64);
    {
        let mut writer = brotli::CompressorWriter::new(&mut out, 65536, quality, lgwin);
        writer.write_all(input).map_err(|e| PackboyError::Codec {
            codec: "Brotli",
            message: e.to_string(),
        })?;
        writer.flush().map_err(|e| PackboyError::Codec {
            codec: "Brotli",
            message: e.to_string(),
        })?;
    }
    Ok(out)
}

pub fn decompress(input: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(expected_len);
    let mut reader = brotli::Decompressor::new(input, 65536);
    reader
        .read_to_end(&mut out)
        .map_err(|e| PackboyError::Codec {
            codec: "Brotli",
            message: e.to_string(),
        })?;
    Ok(out)
}
