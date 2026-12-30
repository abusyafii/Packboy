use std::sync::OnceLock;

/// Number of logistic models combined by the CM-Singularity neural mixer.
pub const NUM_MODELS: usize = 8;

/// Precomputed integer LUTs for `stretch` (logit) and `squash` (sigmoid).
pub struct LogisticTables {
    /// `stretch[p]` for `p in 0..4096` -> log-odds scaled by 256, clamped to `[-2047, 2047]`.
    pub stretch: [i16; 4096],
    /// `squash[x + 2048]` for `x in -2048..2048` -> probability in `1..=4095`.
    pub squash: [u16; 4096],
}

static TABLES: OnceLock<LogisticTables> = OnceLock::new();

pub fn tables() -> &'static LogisticTables {
    TABLES.get_or_init(|| {
        let mut stretch = [0i16; 4096];
        for p in 0..4096usize {
            let clamped = (p as f64).clamp(0.5, 4095.5) / 4096.0;
            let logit = (clamped / (1.0 - clamped)).ln() * 256.0;
            stretch[p] = logit.round().clamp(-2047.0, 2047.0) as i16;
        }

        let mut squash = [2048u16; 4096];
        for idx in 0..4096usize {
            let x = (idx as f64 - 2048.0) / 256.0;
            let p = 4096.0 / (1.0 + (-x).exp());
            squash[idx] = (p.round() as i32).clamp(1, 4095) as u16;
        }

        LogisticTables { stretch, squash }
    })
}

#[inline(always)]
pub fn stretch(p: u16) -> i32 {
    tables().stretch[(p as usize).min(4095)] as i32
}

#[inline(always)]
pub fn squash(x: i32) -> u16 {
    let idx = (x.clamp(-2047, 2047) + 2048) as usize;
    tables().squash[idx]
}

/// Context-indexed online logistic neural mixer + Secondary Symbol Estimation (SSE).
pub struct LogisticMixer {
    /// 256 context-selected weight vectors, each with `NUM_MODELS` weights (Q16 fixed-point).
    weights: Vec<[i32; NUM_MODELS]>,
    /// SSE calibration table: `64` coarse contexts x `33` quantized logit buckets.
    /// Each entry stores `(prob_q12 << 8) | count` packed in `u32` (or simple u16 prob).
    sse: Vec<[u16; 33]>,
}

impl LogisticMixer {
    pub fn new() -> Self {
        // Initialize all model weights equally (1/NUM_MODELS in Q16 = 8192).
        let init_w = [12_000i32; NUM_MODELS];
        let mut sse = vec![[2048u16; 33]; 64];
        for row in &mut sse {
            for (b, slot) in row.iter_mut().enumerate() {
                let x = (b as i32 - 16) * 128; // -2048 .. +2048
                *slot = squash(x) << 4; // Q16 probability (16-bit precision)
            }
        }
        Self {
            weights: vec![init_w; 256],
            sse,
        }
    }

    /// Mixes `NUM_MODELS` log-odds predictions, refines via SSE, and returns `(p_final, p_mix, sse_ctx, sse_bucket, sse_frac)`.
    #[inline(always)]
    pub fn predict(
        &self,
        inputs: &[i32; NUM_MODELS],
        mix_ctx: usize,
        sse_ctx: usize,
    ) -> (u16, u16, usize, usize, i32) {
        let w = &self.weights[mix_ctx & 255];
        let mut sum: i64 = 0;
        for i in 0..NUM_MODELS {
            sum += (w[i] as i64) * (inputs[i] as i64);
        }
        let logit = (sum >> 16).clamp(-2047, 2047) as i32;
        let p_mix = squash(logit);

        // SSE linear interpolation across 33 logit buckets (-2048..+2048 step 128).
        let shifted = (logit + 2048).clamp(0, 4095);
        let bucket = (shifted >> 7) as usize; // 0..=31
        let frac = shifted & 127; // 0..=127
        let row = &self.sse[sse_ctx & 63];
        let p0 = (row[bucket] >> 4) as i32;
        let p1 = (row[bucket + 1] >> 4) as i32;
        let p_sse = (p0 + (((p1 - p0) * frac) >> 7)).clamp(1, 4095) as u16;

        // Blend calibrated SSE probability with direct logistic prediction.
        let p_final = (((p_sse as u32) * 3 + (p_mix as u32)) >> 2).clamp(1, 4095) as u16;
        (p_final, p_mix, sse_ctx & 63, bucket, frac)
    }

    /// Online gradient-descent weight update + SSE adaptation (exact integer math).
    #[inline(always)]
    pub fn update(
        &mut self,
        inputs: &[i32; NUM_MODELS],
        mix_ctx: usize,
        p_mix: u16,
        sse_ctx: usize,
        sse_bucket: usize,
        sse_frac: i32,
        bit: u8,
    ) {
        // Error in [-4095, +4095]
        let err = ((bit as i32) << 12) - (p_mix as i32);
        let w = &mut self.weights[mix_ctx & 255];
        for i in 0..NUM_MODELS {
            // Learning rate ~ 1/128 in fixed point.
            let delta = ((err as i64 * inputs[i] as i64) >> 13) as i32;
            w[i] = (w[i] + delta).clamp(-524_288, 524_288);
        }

        // Update nearest SSE bucket (gentle rate 1/32 for stability).
        let target = if bit != 0 { 65_520i32 } else { 16i32 };
        let idx = if sse_frac >= 64 {
            sse_bucket + 1
        } else {
            sse_bucket
        };
        let slot = &mut self.sse[sse_ctx & 63][idx];
        let cur = *slot as i32;
        *slot = (cur + ((target - cur) >> 5)).clamp(16, 65_520) as u16;
    }
}
