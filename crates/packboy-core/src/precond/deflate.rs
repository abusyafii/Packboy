use crate::error::{PackboyError, Result};
use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};

const MAGIC: &[u8; 4] = b"PBD1";
const TAG_RAW: u8 = 0;
const TAG_ZLIB: u8 = 1;
const TAG_RAW_DEFLATE: u8 = 2;

/// Candidate compression levels verified for bit-exact re-compression.
const VERIFY_LEVELS: [u32; 4] = [6, 9, 1, 5];

/// Scans `input` for embedded Zlib or ZIP-local-entry raw DEFLATE streams.
///
/// Any stream whose re-compression reproduces the EXACT original bytes bit-for-bit
/// is unpacked into its raw uncompressed payload so Packboy's outer solid compressor
/// (LZMA2 / Brotli / CM-Singularity) can achieve dramatically higher compression ratios
/// across PNG/PDF/DOCX/XLSX/JAR/EPUB data with ZERO risk of corruption.
///
/// Returns `Some(transformed)` only if at least one verified stream was unpacked.
pub fn forward_deflate_precomp(input: &[u8]) -> Option<Vec<u8>> {
    if input.len() < 256 {
        return None;
    }

    let mut out = Vec::with_capacity(input.len() + 64);
    out.extend_from_slice(MAGIC);

    let mut cursor = 0usize;
    let mut raw_start = 0usize;
    let mut unpacked_count = 0usize;

    while cursor + 32 < input.len() {
        // 1) Check ZIP Local File Header (PK\x03\x04) with method 8 (DEFLATE) and known size.
        if input[cursor..].starts_with(&[0x50, 0x4B, 0x03, 0x04]) && cursor + 30 <= input.len() {
            let flags = u16::from_le_bytes([input[cursor + 6], input[cursor + 7]]);
            let method = u16::from_le_bytes([input[cursor + 8], input[cursor + 9]]);
            let comp_size = u32::from_le_bytes([
                input[cursor + 18],
                input[cursor + 19],
                input[cursor + 20],
                input[cursor + 21],
            ]) as usize;
            let name_len = u16::from_le_bytes([input[cursor + 26], input[cursor + 27]]) as usize;
            let extra_len = u16::from_le_bytes([input[cursor + 28], input[cursor + 29]]) as usize;
            let data_off = cursor + 30 + name_len + extra_len;

            // Bit 3 (data descriptor) cleared => comp_size is reliable.
            if method == 8
                && (flags & 0x0008) == 0
                && comp_size >= 256
                && comp_size <= 8 * 1024 * 1024
                && data_off + comp_size <= input.len()
            {
                let comp_slice = &input[data_off..data_off + comp_size];
                if let Some((raw_payload, level)) = try_verify_unpack(comp_slice, false) {
                    emit_raw(&mut out, &input[raw_start..data_off]);
                    emit_stream(&mut out, TAG_RAW_DEFLATE, level as u8, &raw_payload);
                    unpacked_count += 1;
                    cursor = data_off + comp_size;
                    raw_start = cursor;
                    continue;
                }
            }
        }

        // 2) Check valid Zlib stream header (CMF/FLG mod 31 == 0, no preset dict).
        let cmf = input[cursor];
        let flg = input[cursor + 1];
        if (cmf & 0x0F) == 8
            && (cmf >> 4) <= 7
            && (flg & 0x20) == 0
            && (((cmf as u16) << 8) | (flg as u16)) % 31 == 0
        {
            if let Some((consumed, raw_payload, level)) =
                try_verify_zlib_at(&input[cursor..])
            {
                emit_raw(&mut out, &input[raw_start..cursor]);
                emit_stream(&mut out, TAG_ZLIB, level as u8, &raw_payload);
                unpacked_count += 1;
                cursor += consumed;
                raw_start = cursor;
                continue;
            }
        }

        cursor += 1;
    }

    if unpacked_count == 0 {
        return None;
    }

    emit_raw(&mut out, &input[raw_start..]);
    Some(out)
}

/// Exact inverse of `forward_deflate_precomp`.
pub fn inverse_deflate_precomp(input: &[u8]) -> Result<Vec<u8>> {
    if input.len() < 4 || &input[..4] != MAGIC {
        return Err(PackboyError::Codec {
            codec: "DeflatePrecomp",
            message: "missing PBD1 magic header".into(),
        });
    }

    let mut pos = 4usize;
    let mut out = Vec::with_capacity(input.len());

    while pos < input.len() {
        let tag = input[pos];
        pos += 1;
        match tag {
            TAG_RAW => {
                if pos + 4 > input.len() {
                    return Err(PackboyError::Codec {
                        codec: "DeflatePrecomp",
                        message: "truncated RAW segment length".into(),
                    });
                }
                let len = u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                if pos + len > input.len() {
                    return Err(PackboyError::Codec {
                        codec: "DeflatePrecomp",
                        message: "truncated RAW segment payload".into(),
                    });
                }
                out.extend_from_slice(&input[pos..pos + len]);
                pos += len;
            }
            TAG_ZLIB | TAG_RAW_DEFLATE => {
                if pos + 5 > input.len() {
                    return Err(PackboyError::Codec {
                        codec: "DeflatePrecomp",
                        message: "truncated DEFLATE segment header".into(),
                    });
                }
                let level = input[pos] as u32;
                let len = u32::from_le_bytes(input[pos + 1..pos + 5].try_into().unwrap()) as usize;
                pos += 5;
                if pos + len > input.len() {
                    return Err(PackboyError::Codec {
                        codec: "DeflatePrecomp",
                        message: "truncated DEFLATE segment payload".into(),
                    });
                }
                let raw_payload = &input[pos..pos + len];
                pos += len;
                let recompressed =
                    recompress_deflate(raw_payload, level, tag == TAG_ZLIB).ok_or_else(|| {
                        PackboyError::Codec {
                            codec: "DeflatePrecomp",
                            message: "failed to reconstruct deflate stream".into(),
                        }
                    })?;
                out.extend_from_slice(&recompressed);
            }
            other => {
                return Err(PackboyError::Codec {
                    codec: "DeflatePrecomp",
                    message: format!("unknown segment tag {other}"),
                });
            }
        }
    }

    Ok(out)
}

fn emit_raw(out: &mut Vec<u8>, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    out.push(TAG_RAW);
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn emit_stream(out: &mut Vec<u8>, tag: u8, level: u8, raw_payload: &[u8]) {
    out.push(tag);
    out.push(level);
    out.extend_from_slice(&(raw_payload.len() as u32).to_le_bytes());
    out.extend_from_slice(raw_payload);
}

fn try_verify_zlib_at(slice: &[u8]) -> Option<(usize, Vec<u8>, u32)> {
    let mut decomp = Decompress::new(true);
    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 8192];
    let max_raw = 8 * 1024 * 1024;

    loop {
        let in_pos = decomp.total_in() as usize;
        if in_pos >= slice.len() {
            return None;
        }
        let before_out = decomp.total_out();
        let status = decomp
            .decompress(&slice[in_pos..], &mut buf, FlushDecompress::None)
            .ok()?;
        let produced = (decomp.total_out() - before_out) as usize;
        if raw.len() + produced > max_raw {
            return None;
        }
        raw.extend_from_slice(&buf[..produced]);
        match status {
            Status::StreamEnd => break,
            Status::Ok => {
                if produced == 0 && (decomp.total_in() as usize) == in_pos {
                    return None;
                }
            }
            Status::BufError => return None,
        }
    }

    let consumed = decomp.total_in() as usize;
    if consumed < 64 || raw.len() <= consumed + 32 {
        return None;
    }

    let orig = &slice[..consumed];
    for &lvl in &VERIFY_LEVELS {
        if let Some(recomp) = recompress_deflate(&raw, lvl, true) {
            if recomp == orig {
                return Some((consumed, raw, lvl));
            }
        }
    }
    None
}

fn try_verify_unpack(comp_slice: &[u8], zlib_header: bool) -> Option<(Vec<u8>, u32)> {
    let mut decomp = Decompress::new(zlib_header);
    let mut raw = Vec::with_capacity(comp_slice.len().saturating_mul(2));
    let mut buf = [0u8; 8192];
    let max_raw = 16 * 1024 * 1024;

    loop {
        let in_pos = decomp.total_in() as usize;
        let before_out = decomp.total_out();
        let status = decomp
            .decompress(&comp_slice[in_pos..], &mut buf, FlushDecompress::Finish)
            .ok()?;
        let produced = (decomp.total_out() - before_out) as usize;
        if raw.len() + produced > max_raw {
            return None;
        }
        raw.extend_from_slice(&buf[..produced]);
        match status {
            Status::StreamEnd => break,
            Status::Ok => {
                if produced == 0 && (decomp.total_in() as usize) == in_pos {
                    return None;
                }
            }
            Status::BufError => return None,
        }
    }

    if (decomp.total_in() as usize) != comp_slice.len() || raw.len() <= comp_slice.len() {
        return None;
    }

    for &lvl in &VERIFY_LEVELS {
        if let Some(recomp) = recompress_deflate(&raw, lvl, zlib_header) {
            if recomp == comp_slice {
                return Some((raw, lvl));
            }
        }
    }
    None
}

fn recompress_deflate(raw: &[u8], level: u32, zlib_header: bool) -> Option<Vec<u8>> {
    let mut comp = Compress::new(Compression::new(level), zlib_header);
    let mut out = Vec::with_capacity(raw.len() / 2 + 64);
    let mut buf = [0u8; 8192];

    loop {
        let in_pos = comp.total_in() as usize;
        let before_out = comp.total_out();
        let status = comp
            .compress(&raw[in_pos..], &mut buf, FlushCompress::Finish)
            .ok()?;
        let produced = (comp.total_out() - before_out) as usize;
        out.extend_from_slice(&buf[..produced]);
        match status {
            Status::StreamEnd => break,
            Status::Ok => {
                if produced == 0 && (comp.total_in() as usize) == in_pos {
                    return None;
                }
            }
            Status::BufError => return None,
        }
    }

    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deflate_precomp_unpacks_and_reconstructs_bit_exact() {
        // Build a synthetic container with two embedded zlib streams + framing bytes.
        let mut payload = String::new();
        for i in 0..400 {
            payload.push_str(&format!(
                "record_{i:04}: Packboy lossless preconditioning stream item val={}\n",
                i * 17
            ));
        }
        let z = recompress_deflate(payload.as_bytes(), 6, true).unwrap();

        let mut blob = Vec::new();
        blob.extend_from_slice(b"HEADER_BYTES_12345");
        blob.extend_from_slice(&z);
        blob.extend_from_slice(b"MIDDLE_FRAME");
        blob.extend_from_slice(&z);
        blob.extend_from_slice(b"TAIL_BYTES");

        let pre = forward_deflate_precomp(&blob).expect("should unpack embedded zlib streams");
        assert!(pre.len() > blob.len(), "unpacked data should expose raw payload");

        let restored = inverse_deflate_precomp(&pre).unwrap();
        assert_eq!(restored, blob, "must reproduce original bytes 100% bit-exact");
    }
}
