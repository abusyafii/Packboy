use std::io::Read;

/// Configuration for normalized FastCDC (Content-Defined Chunking).
#[derive(Debug, Clone, Copy)]
pub struct FastCdcConfig {
    pub min_size: usize,
    pub avg_size: usize,
    pub max_size: usize,
    /// Mask used before avg_size (higher bit count => harder to match => fewer tiny chunks).
    pub mask_s: u64,
    /// Mask used after avg_size (lower bit count => easier to match => tighter size distribution).
    pub mask_l: u64,
}

impl Default for FastCdcConfig {
    fn default() -> Self {
        // 64 KiB min, 256 KiB avg (2^18), 1 MiB max.
        // Normalized level 2: mask_s has 20 bits set, mask_l has 16 bits set.
        Self::new(64 * 1024, 256 * 1024, 1024 * 1024)
    }
}

impl FastCdcConfig {
    pub fn new(min_size: usize, avg_size: usize, max_size: usize) -> Self {
        let bits = (avg_size as f64).log2().round() as u32;
        let bits_s = (bits + 2).min(48);
        let bits_l = bits.saturating_sub(2).max(8);
        Self {
            min_size,
            avg_size,
            max_size,
            mask_s: gear_mask(bits_s),
            mask_l: gear_mask(bits_l),
        }
    }

    /// Smaller chunk profile tuned for higher dedup sensitivity on smaller archives.
    pub fn fine() -> Self {
        Self::new(16 * 1024, 64 * 1024, 256 * 1024)
    }
}

/// Spread bits across the 64-bit fingerprint to keep Gear shift quality high.
const fn gear_mask(bits: u32) -> u64 {
    if bits >= 64 {
        return u64::MAX;
    }
    // Use upper bits because Gear hash shifts left: fp = (fp << 1).wrapping_add(GEAR[b])
    u64::MAX << (64 - bits)
}

/// Deterministic 256-entry 64-bit Gear hash table generated at compile time via SplitMix64.
const GEAR_TABLE: [u64; 256] = {
    let mut table = [0u64; 256];
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut i = 0usize;
    while i < 256 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        table[i] = z ^ (z >> 31);
        i += 1;
    }
    table
};

/// Finds the next content-defined chunk cut point in `data`.
pub fn find_cut_point(data: &[u8], cfg: &FastCdcConfig) -> usize {
    let len = data.len();
    if len <= cfg.min_size {
        return len;
    }

    let max_pos = len.min(cfg.max_size);
    let normal_pos = cfg.avg_size.min(max_pos);

    let mut fp: u64 = 0;
    let mut i = cfg.min_size;

    // Phase 1: strict mask before avg_size (suppresses tiny chunks).
    while i < normal_pos {
        fp = (fp << 1).wrapping_add(GEAR_TABLE[data[i] as usize]);
        if (fp & cfg.mask_s) == 0 {
            return i + 1;
        }
        i += 1;
    }

    // Phase 2: relaxed mask between avg_size and max_size.
    while i < max_pos {
        fp = (fp << 1).wrapping_add(GEAR_TABLE[data[i] as usize]);
        if (fp & cfg.mask_l) == 0 {
            return i + 1;
        }
        i += 1;
    }

    max_pos
}

/// A single content-defined chunk with its BLAKE3 256-bit fingerprint.
#[derive(Debug, Clone)]
pub struct CdcChunk {
    pub data: Vec<u8>,
    pub hash: [u8; 32],
}

/// Streaming FastCDC chunker that uses strictly bounded RAM (~2x max_size) even for 100GB+ files.
pub struct StreamingFastCdc<R: Read> {
    reader: R,
    cfg: FastCdcConfig,
    buf: Vec<u8>,
    filled: usize,
    eof: bool,
}

impl<R: Read> StreamingFastCdc<R> {
    pub fn new(reader: R, cfg: FastCdcConfig) -> Self {
        let cap = (cfg.max_size * 2).max(256 * 1024);
        Self {
            reader,
            cfg,
            buf: vec![0u8; cap],
            filled: 0,
            eof: false,
        }
    }

    /// Reads and returns the next content-defined chunk, or `Ok(None)` at EOF.
    pub fn next_chunk(&mut self) -> std::io::Result<Option<CdcChunk>> {
        while !self.eof && self.filled < self.cfg.max_size {
            let n = self.reader.read(&mut self.buf[self.filled..])?;
            if n == 0 {
                self.eof = true;
                break;
            }
            self.filled += n;
        }

        if self.filled == 0 {
            return Ok(None);
        }

        let cut = if self.eof && self.filled <= self.cfg.min_size {
            self.filled
        } else {
            find_cut_point(&self.buf[..self.filled], &self.cfg)
        };

        let chunk_data = self.buf[..cut].to_vec();
        let hash = *blake3::hash(&chunk_data).as_bytes();

        // Compact remaining bytes to front of buffer.
        let remaining = self.filled - cut;
        if remaining > 0 {
            self.buf.copy_within(cut..self.filled, 0);
        }
        self.filled = remaining;

        Ok(Some(CdcChunk {
            data: chunk_data,
            hash,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn fastcdc_shift_invariance_dedup() {
        // Generate pseudo-random 512 KiB payload.
        let mut base = vec![0u8; 512 * 1024];
        let mut x = 0x1234_5678_9ABC_DEF0u64;
        for b in &mut base {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = (x >> 56) as u8;
        }

        // Insert 137 bytes at the start (breaking fixed-size chunk boundaries completely!).
        let mut shifted = vec![0xAAu8; 137];
        shifted.extend_from_slice(&base);

        let cfg = FastCdcConfig::fine();

        let mut c1 = StreamingFastCdc::new(Cursor::new(&base), cfg);
        let mut hashes1 = std::collections::HashSet::new();
        let mut recon1 = Vec::new();
        while let Some(ch) = c1.next_chunk().unwrap() {
            hashes1.insert(ch.hash);
            recon1.extend_from_slice(&ch.data);
        }
        assert_eq!(recon1, base);

        let mut c2 = StreamingFastCdc::new(Cursor::new(&shifted), cfg);
        let mut matched_bytes = 0usize;
        let mut recon2 = Vec::new();
        while let Some(ch) = c2.next_chunk().unwrap() {
            if hashes1.contains(&ch.hash) {
                matched_bytes += ch.data.len();
            }
            recon2.extend_from_slice(&ch.data);
        }
        assert_eq!(recon2, shifted);
        // Most chunks after the shift must re-synchronize and deduplicate!
        assert!(
            matched_bytes > base.len() / 2,
            "expected >50% shift-invariant dedup, got {matched_bytes}/{}",
            base.len()
        );
    }
}
