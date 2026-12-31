use crate::error::{PackboyError, Result};

const COL_MAGIC: &[u8; 4] = b"PCOL";
const CANDIDATE_DELIMS: [u8; 4] = [b',', b'\t', b';', b'|'];

/// Probes a block to check if it is structured delimited tabular text (CSV, TSV, logs).
/// Returns `Some((delimiter, column_count))` when at least 75% of sampled rows share a uniform
/// column count (`>= 3` columns, `>= 32` rows).
pub fn detect_tabular(data: &[u8]) -> Option<(u8, usize)> {
    if data.len() < 4096 {
        return None;
    }
    let sample_len = data.len().min(64 * 1024);
    let sample = &data[..sample_len];

    // Quick printable text check (skip binary files).
    let printable = sample
        .iter()
        .filter(|&&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7E).contains(&b))
        .count();
    if (printable as f64 / sample.len() as f64) < 0.85 {
        return None;
    }

    let lines: Vec<&[u8]> = sample
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .take(512)
        .collect();
    if lines.len() < 32 {
        return None;
    }

    let mut best: Option<(u8, usize, usize)> = None; // (delim, cols, score)
    for &delim in &CANDIDATE_DELIMS {
        // Histogram of column counts (up to 128 columns).
        let mut hist = [0usize; 129];
        for &line in &lines {
            let count = line.iter().filter(|&&b| b == delim).count() + 1;
            if (3..=128).contains(&count) {
                hist[count] += 1;
            }
        }
        let mut mode_cols = 0usize;
        let mut mode_hits = 0usize;
        for (c, &hits) in hist.iter().enumerate().skip(3) {
            if hits > mode_hits {
                mode_hits = hits;
                mode_cols = c;
            }
        }
        if mode_cols >= 3 && mode_hits * 100 >= lines.len() * 75 {
            let score = mode_hits * mode_cols;
            if best.is_none_or(|(_, _, prev)| score > prev) {
                best = Some((delim, mode_cols, score));
            }
        }
    }

    best.map(|(d, c, _)| (d, c))
}

/// Strictly bijective row-to-column transpose for delimited tabular text (CSV/TSV/logs).
///
/// Groups values of each column contiguously (separated by `\n`, which cannot appear inside
/// any line split by `\n`), preserving irregular/header/footer rows verbatim in an exception
/// lane and preserving exact `\r\n` / `\n` / EOF endings bit-for-bit.
pub fn forward_columnar(input: &[u8]) -> Option<Vec<u8>> {
    let (delim, cols) = detect_tabular(input)?;
    if cols > u16::MAX as usize {
        return None;
    }

    let ends_with_newline = input.ends_with(b"\n");
    let body = if ends_with_newline {
        &input[..input.len() - 1]
    } else {
        input
    };

    let rows: Vec<&[u8]> = if body.is_empty() {
        Vec::new()
    } else {
        body.split(|&b| b == b'\n').collect()
    };

    let total_rows = rows.len();
    if total_rows < 32 || total_rows > u32::MAX as usize {
        return None;
    }

    let expected_delims = cols - 1;
    let bitmap_len = total_rows.div_ceil(8);
    let mut bitmap = vec![0u8; bitmap_len];
    let mut exceptions: Vec<u8> = Vec::new();
    let mut col_bufs: Vec<Vec<u8>> = (0..cols)
        .map(|_| Vec::with_capacity(input.len() / cols + 64))
        .collect();

    let mut normal_rows = 0u32;
    let mut exception_count = 0u32;

    for (row_idx, &row) in rows.iter().enumerate() {
        let d_count = row.iter().filter(|&&b| b == delim).count();
        if d_count == expected_delims {
            bitmap[row_idx >> 3] |= 1u8 << (row_idx & 7);
            let mut col_idx = 0usize;
            for cell in row.split(|&b| b == delim) {
                if normal_rows > 0 {
                    col_bufs[col_idx].push(b'\n');
                }
                col_bufs[col_idx].extend_from_slice(cell);
                col_idx += 1;
            }
            normal_rows += 1;
        } else {
            if exception_count > 0 {
                exceptions.push(b'\n');
            }
            exceptions.extend_from_slice(row);
            exception_count += 1;
        }
    }

    // Require at least 75% of all rows to actually transpose cleanly.
    if (normal_rows as usize) * 100 < total_rows * 75 {
        return None;
    }

    let mut out = Vec::with_capacity(input.len() + bitmap_len + cols * 4 + 32);
    out.extend_from_slice(COL_MAGIC);
    out.push(delim);
    out.push(u8::from(ends_with_newline));
    out.extend_from_slice(&(cols as u16).to_le_bytes());
    out.extend_from_slice(&(total_rows as u32).to_le_bytes());
    out.extend_from_slice(&normal_rows.to_le_bytes());
    out.extend_from_slice(&bitmap);
    out.extend_from_slice(&(exceptions.len() as u32).to_le_bytes());
    out.extend_from_slice(&exceptions);
    for cbuf in &col_bufs {
        out.extend_from_slice(&(cbuf.len() as u32).to_le_bytes());
        out.extend_from_slice(cbuf);
    }

    // Inline bijection guard: guarantee zero corruption before accepting transform.
    let check = inverse_columnar(&out).ok()?;
    if check != input {
        return None;
    }

    Some(out)
}

/// Exact bit-for-bit inverse of `forward_columnar`.
pub fn inverse_columnar(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 16 || &data[0..4] != COL_MAGIC {
        return Err(PackboyError::ChecksumMismatch(
            "invalid ColumnarCsv transform header".into(),
        ));
    }
    let delim = data[4];
    let ends_with_newline = data[5] != 0;
    let cols = u16::from_le_bytes([data[6], data[7]]) as usize;
    let total_rows = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    let normal_rows = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;

    if cols == 0 || normal_rows > total_rows {
        return Err(PackboyError::ChecksumMismatch(
            "corrupted ColumnarCsv dimensions".into(),
        ));
    }

    let bitmap_len = total_rows.div_ceil(8);
    let mut pos = 16usize;
    if pos + bitmap_len + 4 > data.len() {
        return Err(PackboyError::ChecksumMismatch(
            "truncated ColumnarCsv bitmap".into(),
        ));
    }
    let bitmap = &data[pos..pos + bitmap_len];
    pos += bitmap_len;

    let exc_len = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    if pos + exc_len > data.len() {
        return Err(PackboyError::ChecksumMismatch(
            "truncated ColumnarCsv exceptions".into(),
        ));
    }
    let exc_bytes = &data[pos..pos + exc_len];
    pos += exc_len;

    let exception_count = total_rows - normal_rows;
    let mut exc_iter = if exception_count > 0 {
        Some(exc_bytes.split(|&b| b == b'\n'))
    } else {
        None
    };

    let mut col_iters: Vec<std::slice::Split<'_, u8, fn(&u8) -> bool>> = Vec::with_capacity(cols);
    fn is_nl(b: &u8) -> bool {
        *b == b'\n'
    }

    for _ in 0..cols {
        if pos + 4 > data.len() {
            return Err(PackboyError::ChecksumMismatch(
                "truncated ColumnarCsv column length".into(),
            ));
        }
        let clen = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + clen > data.len() {
            return Err(PackboyError::ChecksumMismatch(
                "truncated ColumnarCsv column payload".into(),
            ));
        }
        let cslice = &data[pos..pos + clen];
        pos += clen;
        col_iters.push(cslice.split(is_nl as fn(&u8) -> bool));
    }

    let mut out = Vec::with_capacity(data.len());
    for row_idx in 0..total_rows {
        if row_idx > 0 {
            out.push(b'\n');
        }
        let is_normal = (bitmap[row_idx >> 3] & (1u8 << (row_idx & 7))) != 0;
        if is_normal {
            for (c, iter) in col_iters.iter_mut().enumerate() {
                if c > 0 {
                    out.push(delim);
                }
                let cell = iter.next().ok_or_else(|| {
                    PackboyError::ChecksumMismatch("ColumnarCsv column row count mismatch".into())
                })?;
                out.extend_from_slice(cell);
            }
        } else {
            let line = exc_iter
                .as_mut()
                .and_then(|it| it.next())
                .ok_or_else(|| {
                    PackboyError::ChecksumMismatch("ColumnarCsv exception row mismatch".into())
                })?;
            out.extend_from_slice(line);
        }
    }

    if ends_with_newline {
        out.push(b'\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn columnar_csv_roundtrip_with_crlf_empty_cells_and_exceptions() {
        let mut csv = String::from("# irregular comment header\r\n");
        csv.push_str("id,timestamp,region,status,amount\r\n");
        for i in 0..200u32 {
            if i == 50 {
                csv.push_str("\r\n"); // blank exception row
            }
            csv.push_str(&format!(
                "{i},2026-12-31T10:{:02}:{:02}Z,ap-southeast-1,{},{:.2}\r\n",
                (i / 60) % 60,
                i % 60,
                if i % 3 == 0 { "" } else { "OK" },
                (i as f64) * 1.25
            ));
        }
        csv.push_str("trailing_footer_without_newline");

        let raw = csv.as_bytes();
        let transformed = forward_columnar(raw).expect("should detect CSV");
        let restored = inverse_columnar(&transformed).unwrap();
        assert_eq!(restored, raw);
    }
}
