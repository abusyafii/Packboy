/// Strictly bijective x86-64 BCJ (Branch/Call/Jump) filter.
///
/// Converts relative 32-bit displacements of `CALL (0xE8)` and `JMP (0xE9)`
/// instructions into position-independent absolute targets so recurring function
/// calls collapse into identical 4-byte patterns for downstream compressors.
///
/// Because opcodes `0xE8`/`0xE9` are never altered and both directions step by 5
/// bytes on every match, `inverse_bcj_x86(forward_bcj_x86(x)) == x` is guaranteed
/// for EVERY possible byte sequence.
pub fn forward_bcj_x86(input: &[u8]) -> Vec<u8> {
    let mut out = input.to_vec();
    let len = out.len();
    let mut i = 0usize;
    while i + 5 <= len {
        let op = out[i];
        if op == 0xE8 || op == 0xE9 {
            let rel = i32::from_le_bytes([out[i + 1], out[i + 2], out[i + 3], out[i + 4]]);
            let abs = rel.wrapping_add((i + 5) as i32);
            out[i + 1..i + 5].copy_from_slice(&abs.to_le_bytes());
            i += 5;
        } else {
            i += 1;
        }
    }
    out
}

/// Exact inverse of `forward_bcj_x86`.
pub fn inverse_bcj_x86(input: &[u8]) -> Vec<u8> {
    let mut out = input.to_vec();
    let len = out.len();
    let mut i = 0usize;
    while i + 5 <= len {
        let op = out[i];
        if op == 0xE8 || op == 0xE9 {
            let abs = i32::from_le_bytes([out[i + 1], out[i + 2], out[i + 3], out[i + 4]]);
            let rel = abs.wrapping_sub((i + 5) as i32);
            out[i + 1..i + 5].copy_from_slice(&rel.to_le_bytes());
            i += 5;
        } else {
            i += 1;
        }
    }
    out
}

/// Heuristic check for ELF executables / shared libraries or x86-64 machine code.
pub fn looks_like_x86_binary(data: &[u8]) -> bool {
    if data.len() < 64 {
        return false;
    }
    // ELF header: \x7FELF, class 64-bit or 32-bit, little-endian, machine x86 (3) or x86-64 (62).
    if &data[0..4] == b"\x7FELF" && data.len() >= 20 {
        let machine = u16::from_le_bytes([data[18], data[19]]);
        if machine == 3 || machine == 62 {
            return true;
        }
    }
    // PE header ("MZ")
    if &data[0..2] == b"MZ" {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bcj_x86_strict_bijection() {
        // Adversarial data containing consecutive 0xE8/0xE9 bytes.
        let mut data = vec![0xE8u8, 0xE9, 0xE8, 0x00, 0xFF, 0xE8, 0x10, 0x20, 0x30, 0x40, 0xE9];
        for i in 0..4096usize {
            data.push(((i * 73) ^ 0xE8) as u8);
        }
        let enc = forward_bcj_x86(&data);
        let dec = inverse_bcj_x86(&enc);
        assert_eq!(dec, data);
    }
}
