use crate::codecs::cm::mixer::{squash, stretch};
use crate::codecs::cm::range_coder::{RangeDecoder, RangeEncoder};
use crate::error::{PackboyError, Result};
use std::sync::OnceLock;

const NUM_X_MODELS: usize = 14;

/// Compact 256-state PAQ-style bit-history finite automaton `(n0, n1) -> next_state`.
struct BitHistoryAutomaton {
    next0: [u8; 256],
    next1: [u8; 256],
    init_prob_q16: [u16; 256],
}

static AUTOMATON: OnceLock<BitHistoryAutomaton> = OnceLock::new();

fn automaton() -> &'static BitHistoryAutomaton {
    AUTOMATON.get_or_init(|| {
        // Pack (n0 in 0..16, n1 in 0..16) directly into a 1-byte state `(n0 << 4) | n1` (256 states!).
        // On overflow (>15), halve both counts smoothly to keep adaptation nimble on non-stationary data.
        let mut next0 = [0u8; 256];
        let mut next1 = [0u8; 256];
        let mut init_prob_q16 = [32_768u16; 256];

        for s in 0..256usize {
            let n0 = (s >> 4) & 0x0F;
            let n1 = s & 0x0F;

            // Transition on bit 0
            let (a0, a1) = if n0 < 15 {
                let mut nn0 = n0 + 1;
                let mut nn1 = n1;
                // Discount opposing high count slightly on surprise bit (PAQ behavior)
                if nn1 > 3 && nn0 == 1 {
                    nn1 = (nn1 >> 1).max(1);
                }
                if nn0 > 15 {
                    nn0 = 15;
                }
                (nn0, nn1)
            } else {
                (15, n1 >> 1)
            };
            next0[s] = ((a0 << 4) | a1) as u8;

            // Transition on bit 1
            let (b0, b1) = if n1 < 15 {
                let mut nn1 = n1 + 1;
                let mut nn0 = n0;
                if nn0 > 3 && nn1 == 1 {
                    nn0 = (nn0 >> 1).max(1);
                }
                if nn1 > 15 {
                    nn1 = 15;
                }
                (nn0, nn1)
            } else {
                (n0 >> 1, 15)
            };
            next1[s] = ((b0 << 4) | b1) as u8;

            // Laplace-smoothed initial probability `(n1 + 0.5) / (n0 + n1 + 1.0)` in Q16
            let p = ((n1 as f64) + 0.5) / ((n0 + n1) as f64 + 1.0);
            init_prob_q16[s] = (p * 65_536.0).round().clamp(32.0, 65_504.0) as u16;
        }

        BitHistoryAutomaton {
            next0,
            next1,
            init_prob_q16,
        }
    })
}

/// Adaptive Q16 probability cell for direct low-order models.
#[derive(Clone, Copy)]
struct ProbCell {
    prob: u16,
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

struct HashProbTable {
    cells: Vec<ProbCell>,
    mask: usize,
}

impl HashProbTable {
    fn new(pow2_size: usize) -> Self {
        Self {
            cells: vec![ProbCell::default(); pow2_size],
            mask: pow2_size - 1,
        }
    }

    #[inline(always)]
    fn index(&self, hash: u64) -> usize {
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

/// Indirect Context Model (ICM): stores compact 1-byte bit-history states per hash slot
/// and maps states through a per-model adaptive 256-entry `StateMap`.
struct IcmTable {
    states: Vec<u8>,
    mask: usize,
    state_map: [u16; 256],
}

impl IcmTable {
    fn new(pow2_size: usize) -> Self {
        Self {
            states: vec![0u8; pow2_size],
            mask: pow2_size - 1,
            state_map: automaton().init_prob_q16,
        }
    }

    #[inline(always)]
    fn index(&self, hash: u64) -> usize {
        let h = hash.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        ((h ^ (h >> 29)) as usize) & self.mask
    }

    #[inline(always)]
    fn predict(&self, idx: usize) -> u16 {
        let st = self.states[idx] as usize;
        (self.state_map[st] >> 4).clamp(1, 4095)
    }

    #[inline(always)]
    fn update(&mut self, idx: usize, bit: u8) {
        let st = self.states[idx] as usize;
        // Adapt StateMap probability smoothly (1/32 rate)
        let target = if bit != 0 { 65_520i32 } else { 16i32 };
        let cur = self.state_map[st] as i32;
        self.state_map[st] = (cur + ((target - cur) >> 5)).clamp(16, 65_520) as u16;
        // Advance 1-byte bit-history automaton
        let auto = automaton();
        self.states[idx] = if bit != 0 {
            auto.next1[st]
        } else {
            auto.next0[st]
        };
    }
}

/// Long-range 16 MiB LZ Match Model with dual 4-byte & 8-byte hash indexing.
struct MatchModelX {
    buf: Vec<u8>,
    buf_mask: usize,
    pos: usize,
    head4: Vec<u32>,
    head8: Vec<u32>,
    hash_mask: usize,
    match_pos: usize,
    match_len: usize,
}

impl MatchModelX {
    const BUF_SIZE: usize = 1 << 24; // 16 MiB ring buffer
    const HASH_SIZE: usize = 1 << 20; // 1M slots (4 MiB per table)

    fn new() -> Self {
        Self {
            buf: vec![0u8; Self::BUF_SIZE],
            buf_mask: Self::BUF_SIZE - 1,
            pos: 0,
            head4: vec![0u32; Self::HASH_SIZE],
            head8: vec![0u32; Self::HASH_SIZE],
            hash_mask: Self::HASH_SIZE - 1,
            match_pos: 0,
            match_len: 0,
        }
    }

    #[inline(always)]
    fn hash4(&self, p: usize) -> usize {
        let b0 = self.buf[p.wrapping_sub(1) & self.buf_mask] as u64;
        let b1 = self.buf[p.wrapping_sub(2) & self.buf_mask] as u64;
        let b2 = self.buf[p.wrapping_sub(3) & self.buf_mask] as u64;
        let b3 = self.buf[p.wrapping_sub(4) & self.buf_mask] as u64;
        let v = (b3 << 24) | (b2 << 16) | (b1 << 8) | b0;
        ((v.wrapping_mul(0x9E37_79B9_7F4A_7C15)) >> 44) as usize & self.hash_mask
    }

    #[inline(always)]
    fn hash8(&self, p: usize) -> usize {
        let mut v = 0u64;
        for k in 1..=8 {
            v = (v << 8) | (self.buf[p.wrapping_sub(k) & self.buf_mask] as u64);
        }
        ((v.wrapping_mul(0xBF58_476D_1CE4_E5B9)) >> 44) as usize & self.hash_mask
    }

    #[inline(always)]
    fn on_byte(&mut self, byte: u8) {
        if self.match_len > 0 {
            let expected = self.buf[self.match_pos & self.buf_mask];
            if expected == byte {
                self.match_pos = self.match_pos.wrapping_add(1);
                if self.match_len < 4096 {
                    self.match_len += 1;
                }
            } else {
                self.match_len = 0;
            }
        }

        self.buf[self.pos & self.buf_mask] = byte;
        self.pos += 1;

        if self.pos >= 4 {
            let h4 = self.hash4(self.pos);
            let prev4 = self.head4[h4] as usize;
            self.head4[h4] = self.pos as u32;

            let prev8 = if self.pos >= 8 {
                let h8 = self.hash8(self.pos);
                let p8 = self.head8[h8] as usize;
                self.head8[h8] = self.pos as u32;
                p8
            } else {
                0
            };

            if self.match_len == 0 {
                // Prefer 8-byte match over 4-byte match when available!
                if prev8 > 0 && self.pos.wrapping_sub(prev8) < Self::BUF_SIZE - 16 {
                    let mut ok = true;
                    for k in 1..=8 {
                        if self.buf[prev8.wrapping_sub(k) & self.buf_mask]
                            != self.buf[self.pos.wrapping_sub(k) & self.buf_mask]
                        {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        self.match_pos = prev8;
                        self.match_len = 8;
                    }
                }
                if self.match_len == 0
                    && prev4 > 0
                    && self.pos.wrapping_sub(prev4) < Self::BUF_SIZE - 16
                {
                    let mut ok = true;
                    for k in 1..=4 {
                        if self.buf[prev4.wrapping_sub(k) & self.buf_mask]
                            != self.buf[self.pos.wrapping_sub(k) & self.buf_mask]
                        {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        self.match_pos = prev4;
                        self.match_len = 4;
                    }
                }
            }
        }
    }

    #[inline(always)]
    fn byte_back(&self, dist: usize) -> u8 {
        if dist == 0 || dist > self.pos {
            0
        } else {
            self.buf[self.pos.wrapping_sub(dist) & self.buf_mask]
        }
    }

    #[inline(always)]
    fn match_bucket(&self) -> usize {
        match self.match_len {
            0 => 0,
            1..=5 => 1,
            6..=15 => 2,
            _ => 3,
        }
    }

    #[inline(always)]
    fn predict_logit(&self, bit_index: u8, c0: usize) -> i32 {
        if self.match_len < 4 {
            return 0;
        }
        let next_byte = self.buf[self.match_pos & self.buf_mask];
        let matched_prefix = ((next_byte as u16) >> (8 - bit_index)) as usize;
        let actual_prefix = c0 ^ (1usize << bit_index);
        if matched_prefix != actual_prefix {
            return 0;
        }
        let predicted_bit = (next_byte >> (7 - bit_index)) & 1;
        let conf = match self.match_len {
            4 => 460,
            5..=7 => 720,
            8..=12 => 980,
            13..=24 => 1260,
            25..=64 => 1520,
            _ => 1760,
        };
        if predicted_bit != 0 {
            conf
        } else {
            -conf
        }
    }
}

/// Online automatic record/stride period detector (detects fixed-width rows, tables, structs, raster lines).
struct RecordDetector {
    last_pos: Vec<u32>, // 65,536 bigram -> last position
    period_votes: [u16; 257],
    pub period: usize,
    b1: u8,
    pos: u32,
}

impl RecordDetector {
    fn new() -> Self {
        Self {
            last_pos: vec![0u32; 65_536],
            period_votes: [0u16; 257],
            period: 1,
            b1: 0,
            pos: 0,
        }
    }

    #[inline(always)]
    fn on_byte(&mut self, byte: u8) {
        self.pos = self.pos.wrapping_add(1);
        let bg = ((self.b1 as usize) << 8) | (byte as usize);
        let prev = self.last_pos[bg];
        self.last_pos[bg] = self.pos;
        if prev > 0 {
            let d = self.pos.wrapping_sub(prev) as usize;
            if (2..=256).contains(&d) {
                let v = self.period_votes[d].saturating_add(1);
                self.period_votes[d] = v;
                if v > self.period_votes[self.period] + 4 {
                    self.period = d;
                }
                if v > 4096 {
                    // Decay votes periodically so period can adapt across heterogeneous sections.
                    for slot in &mut self.period_votes {
                        *slot >>= 1;
                    }
                }
            }
        }
        self.b1 = byte;
    }
}

/// 14-Model Singularity-X Context Ensemble (~35 MiB fixed footprint, zero heap churn).
struct SingularityXEnsemble {
    order0: Vec<ProbCell>, // 256
    order1: Vec<ProbCell>, // 65,536
    order2: HashProbTable, // 262,144
    order3: HashProbTable, // 524,288
    order4: HashProbTable, // 1,048,576
    order6: IcmTable,      // 2,097,152 (2 MiB)
    order8: IcmTable,      // 2,097,152 (2 MiB)
    sparse13: IcmTable,    // 262,144
    sparse24: IcmTable,    // 262,144
    word: IcmTable,        // 524,288
    icm3: IcmTable,        // 524,288
    record: IcmTable,      // 524,288
    nibble: IcmTable,      // 262,144
    matcher: MatchModelX,
    rec_det: RecordDetector,

    // Rolling 8-byte history
    h_bytes: [u64; 8],
    cur_word: u64,
    prev_word: u64,
    word_len: u64,

    // Cached indices per bit
    idx0: usize,
    idx1: usize,
    idx2: usize,
    idx3: usize,
    idx4: usize,
    idx6: usize,
    idx8: usize,
    idx_s13: usize,
    idx_s24: usize,
    idx_word: usize,
    idx_icm3: usize,
    idx_rec: usize,
    idx_nib: usize,
}

impl SingularityXEnsemble {
    fn new() -> Self {
        Self {
            order0: vec![ProbCell::default(); 256],
            order1: vec![ProbCell::default(); 65_536],
            order2: HashProbTable::new(1 << 18),
            order3: HashProbTable::new(1 << 19),
            order4: HashProbTable::new(1 << 20),
            order6: IcmTable::new(1 << 21),
            order8: IcmTable::new(1 << 21),
            sparse13: IcmTable::new(1 << 18),
            sparse24: IcmTable::new(1 << 18),
            word: IcmTable::new(1 << 19),
            icm3: IcmTable::new(1 << 19),
            record: IcmTable::new(1 << 19),
            nibble: IcmTable::new(1 << 18),
            matcher: MatchModelX::new(),
            rec_det: RecordDetector::new(),
            h_bytes: [0u64; 8],
            cur_word: 0,
            prev_word: 0,
            word_len: 0,
            idx0: 1,
            idx1: 0,
            idx2: 0,
            idx3: 0,
            idx4: 0,
            idx6: 0,
            idx8: 0,
            idx_s13: 0,
            idx_s24: 0,
            idx_word: 0,
            idx_icm3: 0,
            idx_rec: 0,
            idx_nib: 0,
        }
    }

    #[inline(always)]
    fn byte_class(b: u8) -> usize {
        if b.is_ascii_lowercase() {
            0
        } else if b.is_ascii_uppercase() {
            1
        } else if b.is_ascii_digit() {
            2
        } else if b == b' ' || b == b'\t' {
            3
        } else if b == b'\n' || b == b'\r' {
            4
        } else if b == 0 {
            5
        } else if b.is_ascii_punctuation() {
            6
        } else {
            7
        }
    }

    #[inline(always)]
    fn predict_all(
        &mut self,
        c0: usize,
        bit_idx: u8,
    ) -> ([i32; NUM_X_MODELS], usize, usize, usize, usize, usize) {
        let c0_u64 = c0 as u64;
        let b1 = self.h_bytes[0];
        let b2 = self.h_bytes[1];
        let b3 = self.h_bytes[2];
        let b4 = self.h_bytes[3];
        let b5 = self.h_bytes[4];
        let b6 = self.h_bytes[5];
        let b7 = self.h_bytes[6];
        let b8 = self.h_bytes[7];

        self.idx0 = c0 & 255;
        self.idx1 = ((b1 as usize) << 8) | self.idx0;

        let h2 = (b2 << 16) | (b1 << 8) | c0_u64;
        let h3 = (b3 << 24) | h2;
        let h4 = (b4 << 32) | h3;
        let h6 = h4 ^ ((b5 << 40) | (b6 << 48)).rotate_left(13);
        let h8 = h6 ^ ((b7 << 17) | (b8 << 29)).wrapping_mul(0x517C_C1B7_2722_0A95);

        let h_s13 = (b3 << 20) ^ (b1 << 8) ^ c0_u64;
        let h_s24 = (b4 << 22) ^ (b2 << 10) ^ c0_u64;
        let h_word = self
            .cur_word
            .wrapping_mul(1315423911)
            ^ self.prev_word.rotate_left(17)
            ^ ((self.word_len.min(15)) << 44)
            ^ c0_u64;

        let period = self.rec_det.period;
        let above = self.matcher.byte_back(period) as u64;
        let above_left = self.matcher.byte_back(period + 1) as u64;
        let col_pos = (self.matcher.pos % period.max(1)) as u64;
        let h_rec = (col_pos << 32) ^ (above << 16) ^ (above_left << 8) ^ (b1 << 24) ^ c0_u64;

        let h_nib = ((b4 >> 4) << 20)
            | ((b3 >> 4) << 16)
            | ((b2 >> 4) << 12)
            | ((b1 >> 4) << 8)
            | c0_u64;

        self.idx2 = self.order2.index(h2);
        self.idx3 = self.order3.index(h3);
        self.idx4 = self.order4.index(h4);
        self.idx6 = self.order6.index(h6);
        self.idx8 = self.order8.index(h8);
        self.idx_s13 = self.sparse13.index(h_s13);
        self.idx_s24 = self.sparse24.index(h_s24);
        self.idx_word = self.word.index(h_word);
        self.idx_icm3 = self.icm3.index(h3 ^ 0xA5A5_5A5A);
        self.idx_rec = self.record.index(h_rec);
        self.idx_nib = self.nibble.index(h_nib);

        let inputs = [
            stretch(self.order0[self.idx0].p12()),
            stretch(self.order1[self.idx1].p12()),
            stretch(self.order2.predict(self.idx2)),
            stretch(self.order3.predict(self.idx3)),
            stretch(self.order4.predict(self.idx4)),
            stretch(self.order6.predict(self.idx6)),
            stretch(self.order8.predict(self.idx8)),
            stretch(self.sparse13.predict(self.idx_s13)),
            stretch(self.sparse24.predict(self.idx_s24)),
            stretch(self.word.predict(self.idx_word)),
            stretch(self.icm3.predict(self.idx_icm3)),
            stretch(self.record.predict(self.idx_rec)),
            stretch(self.nibble.predict(self.idx_nib)),
            self.matcher.predict_logit(bit_idx, c0),
        ];

        let mb = self.matcher.match_bucket();
        let b1_u8 = b1 as u8;
        let b2_u8 = b2 as u8;
        let bclass = Self::byte_class(b1_u8);

        let mix_a_ctx = ((bclass << 5) | (mb << 3) | (bit_idx as usize)) & 255;
        let mix_b_ctx = ((((b1_u8 >> 3) as usize) << 3) | (bit_idx as usize)) & 255;
        let meta_ctx = ((mb << 4) | (bclass << 1) | ((bit_idx as usize) >> 2)) & 63;
        let apm1_ctx = ((((b1_u8 >> 4) as usize) << 3) | (bit_idx as usize)) & 127;
        let apm2_ctx =
            (((((b1_u8 ^ b2_u8) >> 5) as usize) << 4) | (usize::from(mb > 0) << 3) | (bit_idx as usize))
                & 127;

        (inputs, mix_a_ctx, mix_b_ctx, meta_ctx, apm1_ctx, apm2_ctx)
    }

    #[inline(always)]
    fn update_bit(&mut self, bit: u8) {
        self.order0[self.idx0].update(bit);
        self.order1[self.idx1].update(bit);
        self.order2.update(self.idx2, bit);
        self.order3.update(self.idx3, bit);
        self.order4.update(self.idx4, bit);
        self.order6.update(self.idx6, bit);
        self.order8.update(self.idx8, bit);
        self.sparse13.update(self.idx_s13, bit);
        self.sparse24.update(self.idx_s24, bit);
        self.word.update(self.idx_word, bit);
        self.icm3.update(self.idx_icm3, bit);
        self.record.update(self.idx_rec, bit);
        self.nibble.update(self.idx_nib, bit);
    }

    #[inline(always)]
    fn finish_byte(&mut self, byte: u8) {
        for i in (1..8).rev() {
            self.h_bytes[i] = self.h_bytes[i - 1];
        }
        self.h_bytes[0] = byte as u64;

        if byte.is_ascii_alphanumeric() || byte == b'_' {
            let lower = byte.to_ascii_lowercase() as u64;
            self.cur_word = self.cur_word.wrapping_mul(31).wrapping_add(lower);
            self.word_len = self.word_len.saturating_add(1);
        } else if self.cur_word != 0 {
            self.prev_word = self.cur_word;
            self.cur_word = 0;
            self.word_len = 0;
        }

        self.matcher.on_byte(byte);
        self.rec_det.on_byte(byte);
    }
}

/// 2-Stage Cascaded Neural Logistic Mixer + Dual Cascaded APM (SSE1 -> SSE2).
struct CascadedMixerX {
    w_a: Vec<[i32; NUM_X_MODELS]>, // 256 x 14
    w_b: Vec<[i32; NUM_X_MODELS]>, // 256 x 14
    w_meta: Vec<[i32; 4]>,         // 64 x 4: [logit_a, logit_b, match_logit, icm_logit]
    apm1: Vec<[u16; 33]>,          // 128 x 33
    apm2: Vec<[u16; 33]>,          // 128 x 33
}

struct MixState {
    mix_a_ctx: usize,
    mix_b_ctx: usize,
    meta_ctx: usize,
    p_a: u16,
    p_b: u16,
    p_meta: u16,
    meta_in: [i32; 4],
    apm1_ctx: usize,
    apm1_bkt: usize,
    apm1_frac: i32,
    apm2_ctx: usize,
    apm2_bkt: usize,
    apm2_frac: i32,
}

impl CascadedMixerX {
    fn new() -> Self {
        let mut apm_init = vec![[2048u16; 33]; 128];
        for row in &mut apm_init {
            for (b, slot) in row.iter_mut().enumerate() {
                let x = (b as i32 - 16) * 128;
                *slot = squash(x) << 4;
            }
        }
        Self {
            w_a: vec![[8_192i32; NUM_X_MODELS]; 256],
            w_b: vec![[8_192i32; NUM_X_MODELS]; 256],
            w_meta: vec![[28_000, 28_000, 6_000, 4_000]; 64],
            apm1: apm_init.clone(),
            apm2: apm_init,
        }
    }

    #[inline(always)]
    fn interp_apm(table: &[[u16; 33]], ctx: usize, logit: i32) -> (u16, usize, i32) {
        let shifted = (logit + 2048).clamp(0, 4095);
        let bkt = (shifted >> 7) as usize;
        let frac = shifted & 127;
        let row = &table[ctx];
        let p0 = (row[bkt] >> 4) as i32;
        let p1 = (row[bkt + 1] >> 4) as i32;
        let p = (p0 + (((p1 - p0) * frac) >> 7)).clamp(1, 4095) as u16;
        (p, bkt, frac)
    }

    #[inline(always)]
    fn update_apm(table: &mut [[u16; 33]], ctx: usize, bkt: usize, frac: i32, bit: u8) {
        let target = if bit != 0 { 65_520i32 } else { 16i32 };
        let idx = if frac >= 64 { bkt + 1 } else { bkt };
        let slot = &mut table[ctx][idx];
        let cur = *slot as i32;
        *slot = (cur + ((target - cur) >> 5)).clamp(16, 65_520) as u16;
    }

    #[inline(always)]
    fn predict(
        &self,
        inputs: &[i32; NUM_X_MODELS],
        mix_a_ctx: usize,
        mix_b_ctx: usize,
        meta_ctx: usize,
        apm1_ctx: usize,
        apm2_ctx: usize,
    ) -> (u16, MixState) {
        let wa = &self.w_a[mix_a_ctx];
        let wb = &self.w_b[mix_b_ctx];
        let mut sum_a = 0i64;
        let mut sum_b = 0i64;
        for i in 0..NUM_X_MODELS {
            let x = inputs[i] as i64;
            sum_a += (wa[i] as i64) * x;
            sum_b += (wb[i] as i64) * x;
        }
        let logit_a = (sum_a >> 16).clamp(-2047, 2047) as i32;
        let logit_b = (sum_b >> 16).clamp(-2047, 2047) as i32;
        let p_a = squash(logit_a);
        let p_b = squash(logit_b);

        let meta_in = [logit_a, logit_b, inputs[13], inputs[10]];
        let wm = &self.w_meta[meta_ctx];
        let mut sum_m = 0i64;
        for i in 0..4 {
            sum_m += (wm[i] as i64) * (meta_in[i] as i64);
        }
        let logit_m = (sum_m >> 16).clamp(-2047, 2047) as i32;
        let p_meta = squash(logit_m);

        // Cascaded APM1 -> APM2 refinement
        let (p_apm1, apm1_bkt, apm1_frac) = Self::interp_apm(&self.apm1, apm1_ctx, logit_m);
        let logit_apm1 = stretch(p_apm1);
        let (p_apm2, apm2_bkt, apm2_frac) = Self::interp_apm(&self.apm2, apm2_ctx, logit_apm1);

        let p_final = (((p_apm2 as u32) * 3 + (p_apm1 as u32)) >> 2).clamp(1, 4095) as u16;

        (
            p_final,
            MixState {
                mix_a_ctx,
                mix_b_ctx,
                meta_ctx,
                p_a,
                p_b,
                p_meta,
                meta_in,
                apm1_ctx,
                apm1_bkt,
                apm1_frac,
                apm2_ctx,
                apm2_bkt,
                apm2_frac,
            },
        )
    }

    #[inline(always)]
    fn update(&mut self, inputs: &[i32; NUM_X_MODELS], st: &MixState, bit: u8) {
        let b12 = (bit as i32) << 12;

        let err_a = b12 - (st.p_a as i32);
        let wa = &mut self.w_a[st.mix_a_ctx];
        for i in 0..NUM_X_MODELS {
            let delta = ((err_a as i64 * inputs[i] as i64) >> 13) as i32;
            wa[i] = (wa[i] + delta).clamp(-524_288, 524_288);
        }

        let err_b = b12 - (st.p_b as i32);
        let wb = &mut self.w_b[st.mix_b_ctx];
        for i in 0..NUM_X_MODELS {
            let delta = ((err_b as i64 * inputs[i] as i64) >> 13) as i32;
            wb[i] = (wb[i] + delta).clamp(-524_288, 524_288);
        }

        let err_m = b12 - (st.p_meta as i32);
        let wm = &mut self.w_meta[st.meta_ctx];
        for i in 0..4 {
            let delta = ((err_m as i64 * st.meta_in[i] as i64) >> 14) as i32;
            wm[i] = (wm[i] + delta).clamp(-524_288, 524_288);
        }

        Self::update_apm(&mut self.apm1, st.apm1_ctx, st.apm1_bkt, st.apm1_frac, bit);
        Self::update_apm(&mut self.apm2, st.apm2_ctx, st.apm2_bkt, st.apm2_frac, bit);
    }
}

/// Compresses `input` with Packboy's 14-model PAQ-class **Singularity-X** neural context mixer.
pub fn compress(input: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = RangeEncoder::with_capacity(input.len() / 2 + 64);
    let mut ensemble = SingularityXEnsemble::new();
    let mut mixer = CascadedMixerX::new();

    for &byte in input {
        let mut c0: usize = 1;
        for bit_idx in 0..8u8 {
            let bit = (byte >> (7 - bit_idx)) & 1;
            let (inputs, ma, mb, mm, a1, a2) = ensemble.predict_all(c0, bit_idx);
            let (p_final, st) = mixer.predict(&inputs, ma, mb, mm, a1, a2);

            encoder.encode_bit(bit, p_final);

            mixer.update(&inputs, &st, bit);
            ensemble.update_bit(bit);
            c0 = (c0 << 1) | (bit as usize);
        }
        ensemble.finish_byte(byte);
    }

    Ok(encoder.finish())
}

/// Exact bit-for-bit inverse of `singularity_x::compress`.
pub fn decompress(input: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    if expected_len > 256 * 1024 * 1024 {
        return Err(PackboyError::Codec {
            codec: "Singularity-X",
            message: format!("unreasonable block size {expected_len}"),
        });
    }

    let mut decoder = RangeDecoder::new(input);
    let mut ensemble = SingularityXEnsemble::new();
    let mut mixer = CascadedMixerX::new();
    let mut out = Vec::with_capacity(expected_len);

    for _ in 0..expected_len {
        let mut c0: usize = 1;
        for bit_idx in 0..8u8 {
            let (inputs, ma, mb, mm, a1, a2) = ensemble.predict_all(c0, bit_idx);
            let (p_final, st) = mixer.predict(&inputs, ma, mb, mm, a1, a2);

            let bit = decoder.decode_bit(p_final);

            mixer.update(&inputs, &st, bit);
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
    fn singularity_x_roundtrip_and_beats_cm_v1_on_structured_data() {
        let mut sample = String::new();
        for i in 0..500u32 {
            sample.push_str(&format!(
                "{{\"id\":{i},\"service\":\"packboy-engine\",\"region\":\"ap-southeast-1\",\"ok\":true,\"bytes\":{}}}\n",
                i * 1024 + 512
            ));
        }
        let raw = sample.as_bytes();

        let v1 = crate::codecs::cm::compress(raw).unwrap();
        let vx = compress(raw).unwrap();

        assert!(
            vx.len() < v1.len(),
            "expected Singularity-X ({}) to beat CM-Singularity v1 ({}) on structured JSON",
            vx.len(),
            v1.len()
        );
        let restored = decompress(&vx, raw.len()).unwrap();
        assert_eq!(restored, raw);
    }

    #[test]
    fn singularity_x_roundtrip_random_and_edge_cases() {
        let empty = compress(&[]).unwrap();
        assert_eq!(decompress(&empty, 0).unwrap(), Vec::<u8>::new());

        let one = compress(&[0xA5]).unwrap();
        assert_eq!(decompress(&one, 1).unwrap(), vec![0xA5]);

        let mut rng = 0xDEAD_BEEF_CAFE_0001u64;
        let rand: Vec<u8> = (0..8_192)
            .map(|_| {
                rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
                (rng >> 56) as u8
            })
            .collect();
        let enc = compress(&rand).unwrap();
        assert_eq!(decompress(&enc, rand.len()).unwrap(), rand);
    }
}
