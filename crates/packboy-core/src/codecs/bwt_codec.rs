use crate::codecs::cm::range_coder::{RangeDecoder, RangeEncoder};
use crate::error::{PackboyError, Result};

const BWT_TILE_SIZE: usize = 2 * 1024 * 1024; // 2 MiB BWT blocks

/// Builds the sentinel suffix array `sa` of length `n + 1` for `input[0..n]` followed by
/// a unique sentinel `$` strictly smaller than every byte `0..=255`.
///
/// Uses O(n log n) radix prefix-doubling with early exit — guaranteed linear memory and
/// completely immune to quadratic worst-case inputs like `"AAAA..."`.
fn build_suffix_array(input: &[u8]) -> Vec<u32> {
    let n = input.len();
    let m = n + 1; // includes sentinel at position n

    let mut sa = vec![0u32; m];
    let mut rank = vec![0u32; m];
    let mut tmp_sa = vec![0u32; m];
    let mut tmp_rank = vec![0u32; m];

    // Initial 1-byte counting sort (alphabet 0..=256: 0 = sentinel, 1..=256 = byte + 1).
    let mut cnt = vec![0usize; 257.max(m + 1)];
    for i in 0..n {
        let r = input[i] as u32 + 1;
        rank[i] = r;
        cnt[r as usize] += 1;
    }
    rank[n] = 0;
    cnt[0] += 1;

    for i in 1..=256 {
        cnt[i] += cnt[i - 1];
    }
    for i in (0..m).rev() {
        let r = rank[i] as usize;
        cnt[r] -= 1;
        sa[cnt[r]] = i as u32;
    }

    // Reassign compact initial ranks.
    tmp_rank[sa[0] as usize] = 0;
    let mut classes = 1usize;
    for i in 1..m {
        if rank[sa[i] as usize] != rank[sa[i - 1] as usize] {
            classes += 1;
        }
        tmp_rank[sa[i] as usize] = (classes - 1) as u32;
    }
    std::mem::swap(&mut rank, &mut tmp_rank);

    if classes == m {
        return sa;
    }

    let mut k = 1usize;
    while k < m {
        // Order suffixes by second half `rank[(i + k) % m]` (cyclic over sentinel-terminated string).
        for i in 0..m {
            let mut p = sa[i] as isize - k as isize;
            if p < 0 {
                p += m as isize;
            }
            tmp_sa[i] = p as u32;
        }

        // Stable counting sort by first half `rank[tmp_sa[i]]`.
        cnt[..classes].fill(0);
        for &p in &tmp_sa {
            cnt[rank[p as usize] as usize] += 1;
        }
        for i in 1..classes {
            cnt[i] += cnt[i - 1];
        }
        for &p in tmp_sa.iter().rev() {
            let r = rank[p as usize] as usize;
            cnt[r] -= 1;
            sa[cnt[r]] = p;
        }

        // Recompute equivalence classes.
        tmp_rank[sa[0] as usize] = 0;
        classes = 1;
        for i in 1..m {
            let cur = sa[i] as usize;
            let prev = sa[i - 1] as usize;
            let cur2 = if cur + k < m { cur + k } else { cur + k - m };
            let prev2 = if prev + k < m { prev + k } else { prev + k - m };
            if rank[cur] != rank[prev] || rank[cur2] != rank[prev2] {
                classes += 1;
            }
            tmp_rank[cur] = (classes - 1) as u32;
        }
        std::mem::swap(&mut rank, &mut tmp_rank);

        if classes == m {
            break;
        }
        k <<= 1;
    }

    sa
}

/// Sentinel BWT returning `(bwt_bytes, primary_index)` where `bwt_bytes.len() == input.len()`.
fn forward_bwt(input: &[u8]) -> (Vec<u8>, u32) {
    let n = input.len();
    if n == 0 {
        return (Vec::new(), 0);
    }
    let sa = build_suffix_array(input);
    let mut bwt = Vec::with_capacity(n);
    let mut primary_index = 0u32;

    for (r, &pos) in sa.iter().enumerate() {
        let p = pos as usize;
        if p == 0 {
            primary_index = r as u32;
        } else {
            bwt.push(input[p - 1]);
        }
    }
    (bwt, primary_index)
}

/// Exact linear-time O(n) LF-mapping inverse of `forward_bwt`.
fn inverse_bwt(bwt: &[u8], primary_index: u32) -> Result<Vec<u8>> {
    let n = bwt.len();
    if n == 0 {
        return Ok(Vec::new());
    }
    let pi = primary_index as usize;
    if pi > n {
        return Err(PackboyError::Codec {
            codec: "BWT-Range",
            message: "invalid BWT primary index".into(),
        });
    }

    let mut counts = [0usize; 256];
    for &b in bwt {
        counts[b as usize] += 1;
    }

    // Row 0 in F is the unique sentinel `$`, so byte 0 starts at row 1.
    let mut base = [0usize; 256];
    let mut acc = 1usize;
    for c in 0..256 {
        base[c] = acc;
        acc += counts[c];
    }

    let mut lf = vec![0u32; n + 1];
    let mut seen = [0usize; 256];
    for r in 0..=n {
        if r == pi {
            continue;
        }
        let idx = if r < pi { r } else { r - 1 };
        let c = bwt[idx] as usize;
        lf[r] = (base[c] + seen[c]) as u32;
        seen[c] += 1;
    }

    let mut out = vec![0u8; n];
    let mut cur = 0usize;
    for pos in (0..n).rev() {
        if cur == pi {
            return Err(PackboyError::Codec {
                codec: "BWT-Range",
                message: "premature sentinel during BWT inverse".into(),
            });
        }
        let idx = if cur < pi { cur } else { cur - 1 };
        out[pos] = bwt[idx];
        cur = lf[cur] as usize;
    }

    Ok(out)
}

/// Move-To-Front + Bijective Zero-Run RLE (`RUNA = 0`, `RUNB = 1`, non-zero MTF `s` -> `s + 1` in `2..=256`).
fn mtf_rle0_encode(bwt: &[u8]) -> Vec<u16> {
    let mut table = [0u8; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        *slot = i as u8;
    }

    let mut syms = Vec::with_capacity(bwt.len() / 2 + 16);
    let mut zero_run = 0usize;

    let flush_zeros = |run: &mut usize, out: &mut Vec<u16>| {
        let mut r = *run;
        while r > 0 {
            if (r & 1) == 1 {
                out.push(0); // RUNA
                r = (r - 1) >> 1;
            } else {
                out.push(1); // RUNB
                r = (r - 2) >> 1;
            }
        }
        *run = 0;
    };

    for &b in bwt {
        if table[0] == b {
            zero_run += 1;
            continue;
        }
        if zero_run > 0 {
            flush_zeros(&mut zero_run, &mut syms);
        }
        let mut pos = 1usize;
        while table[pos] != b {
            pos += 1;
        }
        // Shift 0..pos right by 1 and move `b` to front.
        table.copy_within(0..pos, 1);
        table[0] = b;
        syms.push((pos + 1) as u16); // 2..=256
    }
    if zero_run > 0 {
        flush_zeros(&mut zero_run, &mut syms);
    }

    syms
}

fn mtf_rle0_decode(syms: &[u16], expected_len: usize) -> Result<Vec<u8>> {
    let mut table = [0u8; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        *slot = i as u8;
    }

    let mut out = Vec::with_capacity(expected_len);
    let mut i = 0usize;
    while i < syms.len() {
        if syms[i] <= 1 {
            // Decode bijective base-2 zero run.
            let mut run = 0usize;
            let mut weight = 1usize;
            while i < syms.len() && syms[i] <= 1 {
                let digit = if syms[i] == 0 { 1usize } else { 2usize };
                run = run
                    .checked_add(digit.saturating_mul(weight))
                    .ok_or_else(|| PackboyError::Codec {
                        codec: "BWT-Range",
                        message: "RLE0 run overflow".into(),
                    })?;
                weight = weight.saturating_mul(2);
                i += 1;
            }
            if out.len() + run > expected_len {
                return Err(PackboyError::Codec {
                    codec: "BWT-Range",
                    message: "RLE0 run exceeds tile length".into(),
                });
            }
            let z = table[0];
            out.resize(out.len() + run, z);
        } else {
            let pos = (syms[i] - 1) as usize;
            if pos >= 256 {
                return Err(PackboyError::Codec {
                    codec: "BWT-Range",
                    message: "invalid MTF symbol".into(),
                });
            }
            let b = table[pos];
            table.copy_within(0..pos, 1);
            table[0] = b;
            out.push(b);
            i += 1;
        }
    }

    if out.len() != expected_len {
        return Err(PackboyError::Codec {
            codec: "BWT-Range",
            message: format!(
                "BWT MTF length mismatch: expected {expected_len}, got {}",
                out.len()
            ),
        });
    }
    Ok(out)
}

/// Adaptive bitwise binary-tree probability model for 257-symbol MTF+RLE0 streams
/// conditioned on previous symbol class (8 contexts).
struct AdaptiveSymModel {
    /// 8 contexts x 512 binary-tree nodes (Q16 probability `16..=65520`).
    probs: Vec<[u16; 512]>,
}

impl AdaptiveSymModel {
    fn new() -> Self {
        Self {
            probs: vec![[32_768u16; 512]; 8],
        }
    }

    #[inline(always)]
    fn ctx_for(prev_sym: u16) -> usize {
        match prev_sym {
            0 => 0,
            1 => 1,
            2 => 2,
            3..=4 => 3,
            5..=8 => 4,
            9..=16 => 5,
            17..=48 => 6,
            _ => 7,
        }
    }

    #[inline(always)]
    fn update_prob(p: &mut u16, bit: u8) {
        let target = if bit != 0 { 65_520i32 } else { 16i32 };
        let cur = *p as i32;
        *p = (cur + ((target - cur) >> 5)).clamp(16, 65_520) as u16;
    }

    fn encode_sym(&mut self, enc: &mut RangeEncoder, ctx: usize, sym: u16) {
        // 9-bit binary tree over 0..512 (covers 0..=256 cleanly).
        let row = &mut self.probs[ctx & 7];
        let mut node = 1usize;
        for shift in (0..9).rev() {
            let bit = ((sym >> shift) & 1) as u8;
            let p12 = (row[node] >> 4).clamp(1, 4095);
            enc.encode_bit(bit, p12);
            Self::update_prob(&mut row[node], bit);
            node = (node << 1) | (bit as usize);
        }
    }

    fn decode_sym(&mut self, dec: &mut RangeDecoder<'_>, ctx: usize) -> u16 {
        let row = &mut self.probs[ctx & 7];
        let mut node = 1usize;
        for _ in 0..9 {
            let p12 = (row[node] >> 4).clamp(1, 4095);
            let bit = dec.decode_bit(p12);
            Self::update_prob(&mut row[node], bit);
            node = (node << 1) | (bit as usize);
        }
        (node - 512) as u16
    }
}

/// Compresses `input` using tiled **BWT + MTF + RLE0 + Context-Adaptive Range Coding**.
pub fn compress(input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() / 3 + 64);
    let tile_count = if input.is_empty() {
        0u32
    } else {
        input.len().div_ceil(BWT_TILE_SIZE) as u32
    };
    out.extend_from_slice(&tile_count.to_le_bytes());

    for tile in input.chunks(BWT_TILE_SIZE) {
        let (bwt, primary_index) = forward_bwt(tile);
        let syms = mtf_rle0_encode(&bwt);

        let mut enc = RangeEncoder::with_capacity(syms.len() / 2 + 32);
        let mut model = AdaptiveSymModel::new();
        let mut prev = 0u16;
        for &s in &syms {
            let ctx = AdaptiveSymModel::ctx_for(prev);
            model.encode_sym(&mut enc, ctx, s);
            prev = s;
        }
        let encoded = enc.finish();

        out.extend_from_slice(&(tile.len() as u32).to_le_bytes());
        out.extend_from_slice(&primary_index.to_le_bytes());
        out.extend_from_slice(&(syms.len() as u32).to_le_bytes());
        out.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        out.extend_from_slice(&encoded);
    }

    Ok(out)
}

/// Exact inverse of `bwt_codec::compress`.
pub fn decompress(input: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    if input.len() < 4 {
        return Err(PackboyError::Codec {
            codec: "BWT-Range",
            message: "truncated BWT header".into(),
        });
    }
    let tile_count = u32::from_le_bytes(input[0..4].try_into().unwrap()) as usize;
    let mut pos = 4usize;
    let mut out = Vec::with_capacity(expected_len);

    for _ in 0..tile_count {
        if pos + 16 > input.len() {
            return Err(PackboyError::Codec {
                codec: "BWT-Range",
                message: "truncated BWT tile header".into(),
            });
        }
        let tile_len = u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap()) as usize;
        let primary_index = u32::from_le_bytes(input[pos + 4..pos + 8].try_into().unwrap());
        let sym_count = u32::from_le_bytes(input[pos + 8..pos + 12].try_into().unwrap()) as usize;
        let enc_len = u32::from_le_bytes(input[pos + 12..pos + 16].try_into().unwrap()) as usize;
        pos += 16;

        if pos + enc_len > input.len() {
            return Err(PackboyError::Codec {
                codec: "BWT-Range",
                message: "truncated BWT tile payload".into(),
            });
        }
        let enc_slice = &input[pos..pos + enc_len];
        pos += enc_len;

        let mut dec = RangeDecoder::new(enc_slice);
        let mut model = AdaptiveSymModel::new();
        let mut syms = Vec::with_capacity(sym_count);
        let mut prev = 0u16;
        for _ in 0..sym_count {
            let ctx = AdaptiveSymModel::ctx_for(prev);
            let s = model.decode_sym(&mut dec, ctx);
            syms.push(s);
            prev = s;
        }

        let bwt = mtf_rle0_decode(&syms, tile_len)?;
        let tile_raw = inverse_bwt(&bwt, primary_index)?;
        out.extend_from_slice(&tile_raw);
    }

    if out.len() != expected_len {
        return Err(PackboyError::Codec {
            codec: "BWT-Range",
            message: format!(
                "BWT output length mismatch: expected {expected_len}, got {}",
                out.len()
            ),
        });
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bwt_range_roundtrip_text_repetitive_and_random() {
        // 1. Structured text (should compress very strongly)
        let text = concat!(
            "The quick brown fox jumps over the lazy dog. ",
            "Packboy BWT-MTF-RLE0-Range achieves extreme block-sorting compression!\n"
        )
        .repeat(300);
        let c = compress(text.as_bytes()).unwrap();
        assert!(c.len() < text.len() / 20);
        assert_eq!(decompress(&c, text.len()).unwrap(), text.as_bytes());

        // 2. Pathological all-identical bytes (tests O(n log n) safety!)
        let repeated = vec![b'A'; 40_000];
        let c_rep = compress(&repeated).unwrap();
        assert!(c_rep.len() < 256);
        assert_eq!(decompress(&c_rep, repeated.len()).unwrap(), repeated);

        // 3. Empty and single-byte edge cases
        let c_empty = compress(&[]).unwrap();
        assert_eq!(decompress(&c_empty, 0).unwrap(), Vec::<u8>::new());
        let c_one = compress(&[0x7F]).unwrap();
        assert_eq!(decompress(&c_one, 1).unwrap(), vec![0x7F]);

        // 4. Pseudo-random binary bytes
        let mut rng = 0xCAFE_BABE_1234_5678u64;
        let rand: Vec<u8> = (0..16_384)
            .map(|_| {
                rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
                (rng >> 56) as u8
            })
            .collect();
        let c_rand = compress(&rand).unwrap();
        assert_eq!(decompress(&c_rand, rand.len()).unwrap(), rand);
    }
}
