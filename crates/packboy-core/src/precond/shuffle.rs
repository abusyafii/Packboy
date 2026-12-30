/// Reversible Stride Byte-Transpose + Delta filter.
///
/// Groups byte lanes `0..stride` together and delta-encodes each lane.
/// Strictly bijective for every possible byte sequence and stride >= 2.
pub fn forward_shuffle_delta(input: &[u8], stride: usize) -> Vec<u8> {
    if stride < 2 || input.len() < stride * 2 {
        return input.to_vec();
    }

    let len = input.len();
    let count = len / stride;
    let main_len = count * stride;
    let mut out = vec![0u8; len];

    for lane in 0..stride {
        let base = lane * count;
        let mut prev = 0u8;
        for i in 0..count {
            let b = input[i * stride + lane];
            out[base + i] = b.wrapping_sub(prev);
            prev = b;
        }
    }

    // Copy any trailing bytes verbatim.
    if main_len < len {
        out[main_len..].copy_from_slice(&input[main_len..]);
    }
    out
}

/// Exact inverse of `forward_shuffle_delta`.
pub fn inverse_shuffle_delta(input: &[u8], stride: usize) -> Vec<u8> {
    if stride < 2 || input.len() < stride * 2 {
        return input.to_vec();
    }

    let len = input.len();
    let count = len / stride;
    let main_len = count * stride;
    let mut out = vec![0u8; len];

    for lane in 0..stride {
        let base = lane * count;
        let mut acc = 0u8;
        for i in 0..count {
            acc = acc.wrapping_add(input[base + i]);
            out[i * stride + lane] = acc;
        }
    }

    if main_len < len {
        out[main_len..].copy_from_slice(&input[main_len..]);
    }
    out
}

/// Computes order-0 Shannon entropy in bits/byte (0.0..=8.0).
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0u64; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut h = 0.0;
    for &c in &freq {
        if c > 0 {
            let p = c as f64 / len;
            h -= p * p.log2();
        }
    }
    h
}

/// Probes a sample slice and returns the best stride (`2`, `4`, or `8`) if Shuffle-Delta
/// substantially reduces order-0 entropy (by at least 0.30 bits/byte).
pub fn detect_best_stride(data: &[u8]) -> Option<usize> {
    if data.len() < 4096 {
        return None;
    }
    let sample_len = data.len().min(32 * 1024);
    let sample = &data[..sample_len];
    let base_h = shannon_entropy(sample);
    if base_h < 1.5 {
        return None; // Already extremely low entropy; avoid hurting LZ match lengths.
    }

    let mut best_stride = None;
    let mut best_h = base_h - 0.30;

    for &stride in &[2usize, 4, 8] {
        let transformed = forward_shuffle_delta(sample, stride);
        let h = shannon_entropy(&transformed);
        if h < best_h {
            best_h = h;
            best_stride = Some(stride);
        }
    }

    best_stride
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shuffle_delta_roundtrip_all_strides_and_odd_lengths() {
        for &stride in &[2usize, 4, 8] {
            for len in [0usize, 1, 7, 16, 1023, 4099] {
                let data: Vec<u8> = (0..len)
                    .map(|i| ((i.wrapping_mul(37) ^ (i >> 3)) & 0xFF) as u8)
                    .collect();
                let enc = forward_shuffle_delta(&data, stride);
                let dec = inverse_shuffle_delta(&enc, stride);
                assert_eq!(dec, data, "failed for stride={stride}, len={len}");
            }
        }
    }

    #[test]
    fn detects_stride_on_numeric_waveform() {
        // 32-bit float-like smooth ramp / sine waveform.
        let mut raw = Vec::with_capacity(32 * 1024);
        for i in 0..8192u32 {
            let val: f32 = ((i as f32) * 0.01).sin() * 1000.0;
            raw.extend_from_slice(&val.to_le_bytes());
        }
        let detected = detect_best_stride(&raw);
        assert_eq!(detected, Some(4));
    }
}
