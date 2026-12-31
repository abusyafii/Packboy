use crate::error::{PackboyError, Result};
use std::io::Write;

pub fn compress(input: &[u8], level: i32) -> Result<Vec<u8>> {
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), level).map_err(|e| {
        PackboyError::Codec {
            codec: "Zstd",
            message: e.to_string(),
        }
    })?;
    let _ = encoder.long_distance_matching(true);
    encoder.write_all(input).map_err(|e| PackboyError::Codec {
        codec: "Zstd",
        message: e.to_string(),
    })?;
    encoder.finish().map_err(|e| PackboyError::Codec {
        codec: "Zstd",
        message: e.to_string(),
    })
}

/// Maximum Zstd level 22 with Long-Distance Matching enabled and 128 MiB (`window_log = 27`) window.
pub fn compress_extreme(input: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 22).map_err(|e| {
        PackboyError::Codec {
            codec: "Zstd-Extreme",
            message: e.to_string(),
        }
    })?;
    let _ = encoder.long_distance_matching(true);
    let _ = encoder.window_log(27);
    encoder.write_all(input).map_err(|e| PackboyError::Codec {
        codec: "Zstd-Extreme",
        message: e.to_string(),
    })?;
    encoder.finish().map_err(|e| PackboyError::Codec {
        codec: "Zstd-Extreme",
        message: e.to_string(),
    })
}

pub fn decompress(input: &[u8]) -> Result<Vec<u8>> {
    zstd::stream::decode_all(input).map_err(|e| PackboyError::Codec {
        codec: "Zstd",
        message: e.to_string(),
    })
}
