use crate::codecs::cm::mixer::{stretch, NUM_MODELS};

/// Compact adaptive bit probability cell storing a Q16 probability (`16..=65520`)
/// and an adaptive decay counter (rate shifts from fast initial learning to stable steady-state).
#[derive(Clone, Copy)]
struct ProbCell {
    /// Q12 probability in upper 12 bits + 4 extra fractional bits (16..=65520).
    prob: u16,
    /// Adaptation count (0..=63) to control learning rate smoothly.
    count: u8,
}

impl Default for ProbCell {
    fn default() -> Self {
        Self {
            prob: 32_768,
            count: 0,
        }
    }
}

impl ProbCell {
    #[inline(always)]
    fn p12(self) -> u16 {
        (self.prob >> 4).clamp(1, 4095)
    }

    #[inline(always)]
    fn update(&mut self, bit: u8) {
        let shift = match self.count {
            0..=1 => 2,
            2..=5 => 3,
            6..=15 => 4,
            16..=31 => 5,
            _ => 6,
        };
        if self.count < 63 {
            self.count += 1;
        }
        let target = if bit != 0 { 65_520i32 } else { 16i32 };
        let cur = self.prob as i32;
        self.prob = (cur + ((target - cur) >> shift)).clamp(16, 65_520) as u16;
    }
}

/// Fast power-of-two direct-mapped hashed context table.
struct HashProbTable {
    cells: Vec<ProbCell>,
    mask: usize,
}

impl HashProbTable {
    fn new(pow2_size: usize) -> Self {
        debug_assert!(pow2_size.is_power_of_two());
        Self {
            cells: vec![ProbCell::default(); pow2_size],
            mask: pow2_size - 1,
        }
    }

    #[inline(always)]
    fn index(&self, hash: u64) -> usize {
        // Fibonacci mixing avalanche
        let h = hash.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        ((h ^ (h >> 32)) as usize) & self.mask
    }

    #[inline(always)]
    fn predict(&self, idx: usize) -> u16 {
        self.cells[idx].p12()
    }

    #[inline(always)]
    fn update(&mut self, idx: usize, bit: u8) {
        self.cells[idx].update(bit);
    }
}

/// Long-range LZ Match Predictor Model (2 MiB ring buffer).
///
/// Tracks the longest recent matching byte sequence and predicts the next bit
/// with log-odds confidence proportional to the match length.
struct MatchModel {
    buf: Vec<u8>,
    buf_mask: usize,
    pos: usize,
    head: Vec<u32>,
    hash_mask: usize,
    match_pos: usize,
    match_len: usize,
}

impl MatchModel {
    fn new() -> Self {
        let buf_size = 1 << 21; // 2 MiB sliding window
        let hash_size = 1 << 19; // 512K hash entries (2 MiB)
        Self {
            buf: vec![0u8; buf_size],
            buf_mask: buf_size - 1,
            pos: 0,
            head: vec![0u32; hash_size],
            hash_mask: hash_size - 1,
            match_pos: 0,
            match_len: 0,
        }
    }

    #[inline(always)]
    fn hash4(&self, p: usize) -> usize {
        let b0 = self.buf[p.wrapping_sub(1) & self.buf_mask] as u32;
        let b1 = self.buf[p.wrapping_sub(2) & self.buf_mask] as u32;
        let b2 = self.buf[p.wrapping_sub(3) & self.buf_mask] as u32;
        let b3 = self.buf[p.wrapping_sub(4) & self.buf_mask] as u32;
        let k = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
        ((k.wrapping_mul(2654435761)) >> 13) as usize & self.hash_mask
    }

    /// Call once per completed byte (before encoding/decoding the next byte).
    #[inline(always)]
    fn on_byte(&mut self, byte: u8) {
        self.buf[self.pos & self.buf_mask] = byte;
        self.pos = self.pos.wrapping_add(1);

        if self.pos < 5 {
            return;
        }

        if self.match_len > 0 {
            let expected = self.buf[self.match_pos & self.buf_mask];
            if expected == byte {
                self.match_pos = self.match_pos.wrapping_add(1);
                self.match_len = (self.match_len + 1).min(255);
            } else {
                self.match_len = 0;
            }
        }

        let h = self.hash4(self.pos);
        let prev_pos = self.head[h] as usize;
        self.head[h] = self.pos as u32;

        if self.match_len == 0 && prev_pos >= 4 && self.pos > prev_pos {
            let dist = self.pos - prev_pos;
            if dist < self.buf.len() - 8 {
                // Verify 4-byte match
                let ok = (1..=4).all(|k| {
                    self.buf[(self.pos - k) & self.buf_mask]
                        == self.buf[(prev_pos - k) & self.buf_mask]
                });
                if ok {
                    self.match_pos = prev_pos;
                    self.match_len = 4;
                }
            }
        }
    }

    /// Predicts log-odds for the next bit at `bit_index` (`0..8`, MSB first) given partial byte `c0`.
    #[inline(always)]
    fn predict_logit(&self, bit_index: u8, c0: usize) -> i32 {
        if self.match_len == 0 {
            return 0;
        }
        let candidate = self.buf[self.match_pos & self.buf_mask];
        // Verify that the already-seen prefix bits of this byte still match!
        if bit_index > 0 {
            let expected_prefix = (1usize << bit_index) | ((candidate as usize) >> (8 - bit_index));
            if expected_prefix != c0 {
                return 0;
            }
        }
        let predicted_bit = (candidate >> (7 - bit_index)) & 1;
        // Confidence scales smoothly with match length.
        let conf = match self.match_len {
            4 => 420,
            5..=6 => 640,
            7..=10 => 860,
            11..=20 => 1120,
            _ => 1360,
        };
        if predicted_bit != 0 {
            conf
        } else {
            -conf
        }
    }
}

/// Complete 8-model ensemble feeding the CM-Singularity logistic neural mixer.
///
/// Total footprint: ~8.5 MiB per instance (fixed, zero heap churn during compression).
pub struct ContextEnsemble {
    order0: Vec<ProbCell>, // 256
    order1: Vec<ProbCell>, // 65,536 (exact, collision-free)
    order2: HashProbTable, // 131,072
    order3: HashProbTable, // 262,144
    order4: HashProbTable, // 524,288
    sparse: HashProbTable, // 131,072
    word: HashProbTable,   // 262,144
    matcher: MatchModel,

    // Rolling byte history
    b1: u64,
    b2: u64,
    b3: u64,
    b4: u64,
    // Rolling ASCII word hashes
    cur_word: u64,
    prev_word: u64,

    // Cached indices for current bit to avoid recomputing hashes during update()
    idx0: usize,
    idx1: usize,
    idx2: usize,
    idx3: usize,
    idx4: usize,
    idx_sparse: usize,
    idx_word: usize,
}

impl ContextEnsemble {
    pub fn new() -> Self {
        Self {
            order0: vec![ProbCell::default(); 256],
            order1: vec![ProbCell::default(); 65_536],
            order2: HashProbTable::new(1 << 17),
            order3: HashProbTable::new(1 << 18),
            order4: HashProbTable::new(1 << 19),
            sparse: HashProbTable::new(1 << 17),
            word: HashProbTable::new(1 << 18),
            matcher: MatchModel::new(),
            b1: 0,
            b2: 0,
            b3: 0,
            b4: 0,
            cur_word: 0,
            prev_word: 0,
            idx0: 1,
            idx1: 0,
            idx2: 0,
            idx3: 0,
            idx4: 0,
            idx_sparse: 0,
            idx_word: 0,
        }
    }

    #[inline(always)]
    pub fn predict_all(&mut self, c0: usize, bit_index: u8) -> ([i32; NUM_MODELS], usize, usize) {
        let c0_u64 = c0 as u64;

        self.idx0 = c0 & 255;
        self.idx1 = ((self.b1 as usize) << 8) | self.idx0;

        let h2 = (self.b2 << 16) | (self.b1 << 8) | c0_u64;
        let h3 = (self.b3 << 24) | h2;
        let h4 = (self.b4 << 32) | h3;
        let h_sparse = (self.b3 << 20) ^ (self.b1 << 8) ^ (self.b4 << 12) ^ c0_u64;
        let h_word = self
            .cur_word
            .wrapping_mul(1315423911)
            ^ self.prev_word.rotate_left(17)
            ^ c0_u64;

        self.idx2 = self.order2.index(h2);
        self.idx3 = self.order3.index(h3);
        self.idx4 = self.order4.index(h4);
        self.idx_sparse = self.sparse.index(h_sparse);
        self.idx_word = self.word.index(h_word);

        let inputs = [
            stretch(self.order0[self.idx0].p12()),
            stretch(self.order1[self.idx1].p12()),
            stretch(self.order2.predict(self.idx2)),
            stretch(self.order3.predict(self.idx3)),
            stretch(self.order4.predict(self.idx4)),
            stretch(self.sparse.predict(self.idx_sparse)),
            stretch(self.word.predict(self.idx_word)),
            self.matcher.predict_logit(bit_index, c0),
        ];

        // Mixer context: (top 5 bits of prev byte) | (current bit_index 0..7)
        let mix_ctx = (((self.b1 as usize) & 0xF8) | (bit_index as usize)) & 255;
        // SSE context: (top 3 bits of prev byte) | (bit_index 0..7)
        let sse_ctx = ((((self.b1 as usize) >> 5) << 3) | (bit_index as usize)) & 63;

        (inputs, mix_ctx, sse_ctx)
    }

    #[inline(always)]
    pub fn update_bit(&mut self, bit: u8) {
        self.order0[self.idx0].update(bit);
        self.order1[self.idx1].update(bit);
        self.order2.update(self.idx2, bit);
        self.order3.update(self.idx3, bit);
        self.order4.update(self.idx4, bit);
        self.sparse.update(self.idx_sparse, bit);
        self.word.update(self.idx_word, bit);
    }

    #[inline(always)]
    pub fn finish_byte(&mut self, byte: u8) {
        self.b4 = self.b3;
        self.b3 = self.b2;
        self.b2 = self.b1;
        self.b1 = byte as u64;

        // Word model tracking (letters, digits, underscore).
        if byte.is_ascii_alphanumeric() || byte == b'_' {
            let lower = byte.to_ascii_lowercase() as u64;
            self.cur_word = self.cur_word.wrapping_mul(31).wrapping_add(lower);
        } else if self.cur_word != 0 {
            self.prev_word = self.cur_word;
            self.cur_word = 0;
        }

        self.matcher.on_byte(byte);
    }
}
