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

/// Strictly bijective ARM64 (AArch64) BCJ filter.
///
/// Normalizes 26-bit PC-relative word offsets in 4-byte aligned `BL` (`0x9400_0000`)
/// and `B` (`0x1400_0000`) instructions into position-independent absolute targets.
///
/// Because the top 6 opcode bits (`0xFC00_0000`) are never modified and the 26-bit
/// immediate is transformed modulo `2^26` on fixed 4-byte word boundaries,
/// `inverse_bcj_arm64(forward_bcj_arm64(x)) == x` holds for EVERY byte sequence.
pub fn forward_bcj_arm64(input: &[u8]) -> Vec<u8> {
    let mut out = input.to_vec();
    let aligned_len = out.len() & !3usize;
    let mut i = 0usize;
    while i < aligned_len {
        let instr = u32::from_le_bytes([out[i], out[i + 1], out[i + 2], out[i + 3]]);
        let op = instr & 0xFC00_0000;
        if op == 0x9400_0000 || op == 0x1400_0000 {
            let pc_words = (i >> 2) as u32;
            let imm26 = instr & 0x03FF_FFFF;
            let abs = imm26.wrapping_add(pc_words) & 0x03FF_FFFF;
            let encoded = op | abs;
            out[i..i + 4].copy_from_slice(&encoded.to_le_bytes());
        }
        i += 4;
    }
    out
}

/// Exact inverse of `forward_bcj_arm64`.
pub fn inverse_bcj_arm64(input: &[u8]) -> Vec<u8> {
    let mut out = input.to_vec();
    let aligned_len = out.len() & !3usize;
    let mut i = 0usize;
    while i < aligned_len {
        let instr = u32::from_le_bytes([out[i], out[i + 1], out[i + 2], out[i + 3]]);
        let op = instr & 0xFC00_0000;
        if op == 0x9400_0000 || op == 0x1400_0000 {
            let pc_words = (i >> 2) as u32;
            let abs = instr & 0x03FF_FFFF;
            let imm26 = abs.wrapping_sub(pc_words) & 0x03FF_FFFF;
            let decoded = op | imm26;
            out[i..i + 4].copy_from_slice(&decoded.to_le_bytes());
        }
        i += 4;
    }
    out
}

/// Heuristic check for ELF executables / shared libraries or x86-64 machine code.
pub fn looks_like_x86_binary(data: &[u8]) -> bool {
    if data.len() < 64 {
        return false;
    }
    // ELF header: \x7FELF, machine x86 (3) or x86-64 (62).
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

/// Heuristic check for ELF AArch64 (ARM64) or Mach-O ARM64 executables / libraries.
pub fn looks_like_arm64_binary(data: &[u8]) -> bool {
    if data.len() < 64 {
        return false;
    }
    // ELF header: \x7FELF, machine EM_AARCH64 (183 / 0x00B7)
    if &data[0..4] == b"\x7FELF" && data.len() >= 20 {
        let machine = u16::from_le_bytes([data[18], data[19]]);
        if machine == 183 {
            return true;
        }
    }
    // Mach-O 64-bit little-endian (0xFEEDFACF) with CPU_TYPE_ARM64 (0x0100000C)
    if &data[0..4] == &[0xCF, 0xFA, 0xED, 0xFE] && data.len() >= 8 {
        let cputype = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        if cputype == 0x0100_000C {
            return true;
        }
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

    #[test]
    fn bcj_arm64_strict_bijection_and_call_normalization() {
        // Build synthetic AArch64 code calling the exact same target address 0x2000 repeatedly.
        let mut data = vec![0u8; 4099]; // intentionally non-4-byte-multiple tail!
        data[0..4].copy_from_slice(b"\x7FELF");
        data[18..20].copy_from_slice(&183u16.to_le_bytes());
        assert!(looks_like_arm64_binary(&data));

        let target_word: i32 = 0x800;
        for word_idx in (16..900).step_by(3) {
            let rel = (target_word - word_idx as i32) as u32 & 0x03FF_FFFF;
            let bl_instr = 0x9400_0000u32 | rel;
            let off = word_idx * 4;
            data[off..off + 4].copy_from_slice(&bl_instr.to_le_bytes());
        }
        data[4096] = 0xAB;
        data[4097] = 0xCD;
        data[4098] = 0xEF;

        let enc = forward_bcj_arm64(&data);
        // Every transformed BL instruction should now encode the exact same absolute word target!
        let first_enc = u32::from_le_bytes(enc[16 * 4..16 * 4 + 4].try_into().unwrap());
        let second_enc = u32::from_le_bytes(enc[19 * 4..19 * 4 + 4].try_into().unwrap());
        assert_eq!(first_enc, second_enc);
        assert_eq!(first_enc, 0x9400_0000u32 | (target_word as u32));

        let dec = inverse_bcj_arm64(&enc);
        assert_eq!(dec, data);
    }
}
