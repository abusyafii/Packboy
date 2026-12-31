pub mod mixer;
pub mod models;
pub mod range_coder;
pub mod singularity_x;

use crate::error::{PackboyError, Result};
use mixer::LogisticMixer;
use models::ContextEnsemble;
use range_coder::{RangeDecoder, RangeEncoder};

/// Compresses `input` using Packboy's pure-Rust **CM-Singularity** Bitwise Logistic Context-Mixing engine.
pub fn compress(input: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = RangeEncoder::with_capacity(input.len() / 2 + 64);
    let mut ensemble = ContextEnsemble::new();
    let mut mixer = LogisticMixer::new();

    for &byte in input {
        let mut c0: usize = 1;
        for bit_idx in 0..8u8 {
            let bit = (byte >> (7 - bit_idx)) & 1;
            let (inputs, mix_ctx, sse_ctx) = ensemble.predict_all(c0, bit_idx);
            let (p_final, p_mix, s_ctx, s_bkt, s_frac) = mixer.predict(&inputs, mix_ctx, sse_ctx);

            encoder.encode_bit(bit, p_final);

            mixer.update(&inputs, mix_ctx, p_mix, s_ctx, s_bkt, s_frac, bit);
            ensemble.update_bit(bit);
            c0 = (c0 << 1) | (bit as usize);
        }
        ensemble.finish_byte(byte);
    }

    Ok(encoder.finish())
}

/// Decompresses a CM-Singularity stream back into `expected_len` exact original bytes.
pub fn decompress(input: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    if expected_len > 256 * 1024 * 1024 {
        return Err(PackboyError::Codec {
            codec: "CM-Singularity",
            message: format!("unreasonable block size {expected_len}"),
        });
    }

    let mut decoder = RangeDecoder::new(input);
    let mut ensemble = ContextEnsemble::new();
    let mut mixer = LogisticMixer::new();
    let mut out = Vec::with_capacity(expected_len);

    for _ in 0..expected_len {
        let mut c0: usize = 1;
        for bit_idx in 0..8u8 {
            let (inputs, mix_ctx, sse_ctx) = ensemble.predict_all(c0, bit_idx);
            let (p_final, p_mix, s_ctx, s_bkt, s_frac) = mixer.predict(&inputs, mix_ctx, sse_ctx);

            let bit = decoder.decode_bit(p_final);

            mixer.update(&inputs, mix_ctx, p_mix, s_ctx, s_bkt, s_frac, bit);
            ensemble.update_bit(bit);
            c0 = (c0 << 1) | (bit as usize);
        }
        let byte = (c0 & 0xFF) as u8;
        out.push(byte);
        ensemble.finish_byte(byte);
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cm_singularity_roundtrip_and_beats_raw() {
        let text = concat!(
            "Packboy Hyper-Adaptive Engine combines FastCDC global deduplication, ",
            "reversible semantic pre-conditioning, and a pure-Rust logistic context-mixing ",
            "arithmetic coder called CM-Singularity. Zero corruption guaranteed via BLAKE3!\n"
        )
        .repeat(400);
        let raw = text.as_bytes();
        let compressed = compress(raw).unwrap();
        assert!(
            compressed.len() < raw.len() / 20,
            "expected massive compression on structured text, got {} vs {}",
            compressed.len(),
            raw.len()
        );
        let restored = decompress(&compressed, raw.len()).unwrap();
        assert_eq!(restored, raw);
    }

    #[test]
    fn cm_singularity_roundtrip_random_and_edge_cases() {
        // Empty input
        let empty = compress(&[]).unwrap();
        assert_eq!(decompress(&empty, 0).unwrap(), Vec::<u8>::new());

        // Single byte
        for b in [0u8, 1, 127, 255] {
            let c = compress(&[b]).unwrap();
            assert_eq!(decompress(&c, 1).unwrap(), vec![b]);
        }

        // Pseudo-random binary bytes
        let mut rng = 0x1234_5678_9ABC_DEF0u64;
        let data: Vec<u8> = (0..16_384)
            .map(|_| {
                rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                (rng >> 56) as u8
            })
            .collect();
        let c = compress(&data).unwrap();
        let d = decompress(&c, data.len()).unwrap();
        assert_eq!(d, data);
    }
}
