/// 32-bit carryless bitwise arithmetic / range coder (PAQ/FPAQ0-style).
///
/// Probabilities `p` are 12-bit fixed-point integers in `1..=4095` representing
/// `P(bit = 1) = p / 4096`. Guaranteed 100% bit-exact round-trip across all platforms.
pub struct RangeEncoder {
    low: u32,
    high: u32,
    out: Vec<u8>,
}

impl RangeEncoder {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            low: 0,
            high: u32::MAX,
            out: Vec::with_capacity(cap),
        }
    }

    #[inline(always)]
    pub fn encode_bit(&mut self, bit: u8, prob_one: u16) {
        let p = prob_one.clamp(1, 4095) as u64;
        let diff = (self.high - self.low) as u64;
        let mid = self.low + ((diff * p) >> 12) as u32;

        if bit != 0 {
            self.high = mid;
        } else {
            self.low = mid.wrapping_add(1);
        }

        while ((self.low ^ self.high) & 0xFF00_0000) == 0 {
            self.out.push((self.low >> 24) as u8);
            self.low <<= 8;
            self.high = (self.high << 8) | 0xFF;
        }
    }

    pub fn finish(mut self) -> Vec<u8> {
        for _ in 0..4 {
            self.out.push((self.low >> 24) as u8);
            self.low <<= 8;
        }
        self.out
    }
}

pub struct RangeDecoder<'a> {
    low: u32,
    high: u32,
    code: u32,
    data: &'a [u8],
    pos: usize,
}

impl<'a> RangeDecoder<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        let mut dec = Self {
            low: 0,
            high: u32::MAX,
            code: 0,
            data,
            pos: 0,
        };
        for _ in 0..4 {
            dec.code = (dec.code << 8) | (dec.next_byte() as u32);
        }
        dec
    }

    #[inline(always)]
    fn next_byte(&mut self) -> u8 {
        if self.pos < self.data.len() {
            let b = self.data[self.pos];
            self.pos += 1;
            b
        } else {
            0
        }
    }

    #[inline(always)]
    pub fn decode_bit(&mut self, prob_one: u16) -> u8 {
        let p = prob_one.clamp(1, 4095) as u64;
        let diff = (self.high - self.low) as u64;
        let mid = self.low + ((diff * p) >> 12) as u32;

        let bit = if self.code <= mid {
            self.high = mid;
            1
        } else {
            self.low = mid.wrapping_add(1);
            0
        };

        while ((self.low ^ self.high) & 0xFF00_0000) == 0 {
            self.low <<= 8;
            self.high = (self.high << 8) | 0xFF;
            self.code = (self.code << 8) | (self.next_byte() as u32);
        }

        bit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_coder_exact_roundtrip() {
        let mut enc = RangeEncoder::with_capacity(1024);
        let mut bits = Vec::new();
        let mut probs = Vec::new();

        let mut x = 0xDEADBEEFCAFEBABEu64;
        for i in 0..10_000u32 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            let p = match i % 5 {
                0 => 1,
                1 => 4095,
                2 => 2048,
                _ => ((x >> 48) as u16 % 4095) + 1,
            };
            let b = ((x >> 63) & 1) as u8;
            bits.push(b);
            probs.push(p);
            enc.encode_bit(b, p);
        }

        let stream = enc.finish();
        let mut dec = RangeDecoder::new(&stream);
        for (&expected, &p) in bits.iter().zip(probs.iter()) {
            assert_eq!(dec.decode_bit(p), expected);
        }
    }
}
