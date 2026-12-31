use crate::error::{PackboyError, Result};

const LZP_MAGIC: &[u8; 4] = b"PLZP";
const TABLE_BITS: usize = 20; // 1,048,576 entries (4 MiB hash table)
const TABLE_SIZE: usize = 1 << TABLE_BITS;
const TABLE_MASK: usize = TABLE_SIZE - 1;
const MIN_MATCH: usize = 6;

#[inline(always)]
fn hash_ctx4(data: &[u8], pos: usize) -> usize {
    let v = u32::from_le_bytes([data[pos - 4], data[pos - 3], data[pos - 2], data[pos - 1]]);
    let h = (v as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    ((h >> (64 - TABLE_BITS)) as usize) & TABLE_MASK
}

#[inline]
fn write_varint(mut val: usize, out: &mut Vec<u8>) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
            out.push(byte);
        } else {
            out.push(byte);
            break;
        }
    }
}

#[inline]
fn read_varint(data: &[u8], pos: &mut usize) -> Result<usize> {
    let mut val = 0usize;
    let mut shift = 0u32;
    loop {
        if *pos >= data.len() {
            return Err(PackboyError::ChecksumMismatch(
                "truncated LZP varint".into(),
            ));
        }
        let b = data[*pos];
        *pos += 1;
        val |= ((b & 0x7F) as usize) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 63 {
            return Err(PackboyError::ChecksumMismatch("LZP varint overflow".into()));
        }
    }
}

/// Strictly bijective long-range Order-4 LZP (Lempel-Ziv Prediction) pre-conditioner.
///
/// Folds repeated multi-megabyte phrases predicted by a 4-byte context into compact
/// match-length tokens before BWT or neural context-mixing. Returns `None` if LZP does
/// not reduce the stream size by at least 8%.
pub fn forward_lzp(input: &[u8]) -> Option<Vec<u8>> {
    if input.len() < 4096 {
        return None;
    }

    // Choose the least frequent byte value as the escape marker.
    let mut freq = [0u64; 256];
    for &b in input {
        freq[b as usize] += 1;
    }
    let mut escape = 0u8;
    let mut min_freq = u64::MAX;
    for (b, &c) in freq.iter().enumerate() {
        if c < min_freq {
            min_freq = c;
            escape = b as u8;
        }
    }

    let mut table = vec![0u32; TABLE_SIZE];
    let mut out = Vec::with_capacity(input.len() / 2 + 64);
    out.extend_from_slice(LZP_MAGIC);
    out.push(escape);

    let len = input.len();
    let mut i = 0usize;

    // Emit first 4 bytes verbatim (with escaping) so context-4 is primed.
    while i < 4 && i < len {
        let b = input[i];
        out.push(b);
        if b == escape {
            out.push(0);
        }
        i += 1;
    }

    while i < len {
        let h = hash_ctx4(input, i);
        let pred = table[h] as usize;
        table[h] = i as u32;

        if pred != 0 && pred < i && input[pred] == input[i] {
            let mut m = 1usize;
            let max_m = len - i;
            while m < max_m && input[pred + m] == input[i + m] {
                m += 1;
            }
            if m >= MIN_MATCH {
                out.push(escape);
                write_varint(m - MIN_MATCH + 1, &mut out);
                i += m;
                continue;
            }
        }

        let b = input[i];
        out.push(b);
        if b == escape {
            out.push(0);
        }
        i += 1;
    }

    // Only accept LZP if it substantially shrinks the stream (>= 8% saved).
    if out.len() >= (input.len() * 92) / 100 {
        return None;
    }

    Some(out)
}

/// Exact bit-for-bit inverse of `forward_lzp`.
pub fn inverse_lzp(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 5 || &data[0..4] != LZP_MAGIC {
        return Err(PackboyError::ChecksumMismatch(
            "invalid LZP transform header".into(),
        ));
    }
    let escape = data[4];
    let mut pos = 5usize;
    let mut table = vec![0u32; TABLE_SIZE];
    let mut out = Vec::with_capacity(data.len().saturating_mul(2));

    while pos < data.len() {
        let cur_out = out.len();
        let pred = if cur_out >= 4 {
            let h = hash_ctx4(&out, cur_out);
            let p = table[h] as usize;
            table[h] = cur_out as u32;
            p
        } else {
            0
        };

        let b = data[pos];
        pos += 1;
        if b != escape {
            out.push(b);
        } else {
            let code = read_varint(data, &mut pos)?;
            if code == 0 {
                out.push(escape);
            } else {
                let m = code - 1 + MIN_MATCH;
                if pred == 0 || pred >= cur_out {
                    return Err(PackboyError::ChecksumMismatch(
                        "LZP match references invalid prediction offset".into(),
                    ));
                }
                out.reserve(m);
                for k in 0..m {
                    let v = out[pred + k];
                    out.push(v);
                }
            }
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lzp_folds_long_range_repetitions_and_roundtrips_bit_exact() {
        let base = concat!(
            "2026-12-31 INFO worker=4 module=packboy::phae::extreme status=200 ",
            "message=\"Long range repeated telemetry line with structured fields\" latency_us=42\n"
        );
        let mut data = Vec::new();
        for i in 0..600u32 {
            data.extend_from_slice(base.as_bytes());
            data.extend_from_slice(format!("seq={i:05}\n").as_bytes());
        }
        // Include all 256 byte values to stress escape handling.
        for b in 0..=255u8 {
            data.push(b);
        }

        let enc = forward_lzp(&data).expect("LZP should fold repetitive stream");
        assert!(enc.len() < data.len() / 2);
        let dec = inverse_lzp(&enc).unwrap();
        assert_eq!(dec, data);
    }
}
