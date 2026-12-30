use crate::error::{PackboyError, Result};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_JOIN_SEQ: AtomicU64 = AtomicU64::new(1);

/// Parses human-friendly byte size strings (e.g. `2G`, `512M`, `100K`, `4096`, `1.5GB`).
pub fn parse_byte_size(input: &str) -> Result<u64> {
    let s = input.trim();
    if s.is_empty() {
        return Err(PackboyError::Other("split size cannot be empty".into()));
    }
    let split_idx = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let num_str = &s[..split_idx];
    let unit = s[split_idx..].trim().to_ascii_uppercase();

    let val: f64 = num_str.parse().map_err(|_| {
        PackboyError::Other(format!("invalid split size '{input}' (expected e.g. 500M, 2G, 64K)"))
    })?;
    if !val.is_finite() || val <= 0.0 {
        return Err(PackboyError::Other(format!(
            "split size must be positive: '{input}'"
        )));
    }

    let mult: f64 = match unit.as_str() {
        "" | "B" => 1.0,
        "K" | "KB" | "KIB" => 1024.0,
        "M" | "MB" | "MIB" => 1024.0 * 1024.0,
        "G" | "GB" | "GIB" => 1024.0 * 1024.0 * 1024.0,
        "T" | "TB" | "TIB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => {
            return Err(PackboyError::Other(format!(
                "unknown size unit '{unit}' in '{input}' (use B, K, M, G, or T)"
            )));
        }
    };

    let bytes = (val * mult).round() as u64;
    if bytes < 1024 {
        return Err(PackboyError::Other(
            "split volume size must be at least 1 KiB (1024 bytes)".into(),
        ));
    }
    Ok(bytes)
}

/// Splits an archive file into sequential `.part001`, `.part002`, ... volumes of at most `volume_bytes`.
///
/// Removes the original unsplit file only after all volumes have been written and synced.
/// If the file already fits within `volume_bytes`, returns `Ok(vec![archive_path.to_path_buf()])` unchanged.
pub fn split_archive_file(archive_path: &Path, volume_bytes: u64) -> Result<Vec<PathBuf>> {
    if volume_bytes < 1024 {
        return Err(PackboyError::Other(
            "split volume size must be at least 1024 bytes".into(),
        ));
    }
    let total_len = fs::metadata(archive_path)?.len();
    if total_len <= volume_bytes {
        return Ok(vec![archive_path.to_path_buf()]);
    }

    let mut reader = BufReader::with_capacity(512 * 1024, File::open(archive_path)?);
    let mut volumes = Vec::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut part_num = 1usize;
    let mut remaining_total = total_len;

    let write_res: Result<()> = (|| {
        while remaining_total > 0 {
            let part_path = volume_part_path(archive_path, part_num);
            let mut writer = BufWriter::with_capacity(512 * 1024, File::create(&part_path)?);
            let mut to_copy = remaining_total.min(volume_bytes);

            while to_copy > 0 {
                let want = (to_copy as usize).min(buf.len());
                let n = reader.read(&mut buf[..want])?;
                if n == 0 {
                    break;
                }
                writer.write_all(&buf[..n])?;
                to_copy -= n as u64;
                remaining_total -= n as u64;
            }

            writer.flush()?;
            writer.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            volumes.push(part_path);
            part_num += 1;
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        for v in &volumes {
            let _ = fs::remove_file(v);
        }
        return Err(err);
    }

    drop(reader);
    fs::remove_file(archive_path)?;
    Ok(volumes)
}

/// Formats `archive.pboy` + `1` -> `archive.pboy.part001`.
pub fn volume_part_path(base_archive: &Path, part_num: usize) -> PathBuf {
    let mut os = base_archive.as_os_str().to_os_string();
    os.push(format!(".part{part_num:03}"));
    PathBuf::from(os)
}

/// Detects if `path` is part of a `.part001`, `.part002`, ... split archive series.
/// Returns `Some((base_archive_path, ordered_volume_paths))` when matched.
pub fn detect_split_series(path: &Path) -> Option<(PathBuf, Vec<PathBuf>)> {
    let file_name = path.file_name()?.to_string_lossy();
    let idx = file_name.rfind(".part")?;
    let digits = &file_name[idx + 5..];
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }

    let base_name = &file_name[..idx];
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let base_path = parent.join(base_name);

    let mut parts = Vec::new();
    let mut num = 1usize;
    loop {
        let candidate = volume_part_path(&base_path, num);
        if candidate.is_file() {
            parts.push(candidate);
            num += 1;
        } else {
            break;
        }
    }

    if parts.is_empty() {
        None
    } else {
        Some((base_path, parts))
    }
}

/// Joins a `.part001`..`.partNNN` split archive series back into `output_path` atomically.
pub fn join_split_volumes(any_part_path: &Path, output_path: &Path) -> Result<u64> {
    let (_base, parts) = detect_split_series(any_part_path).ok_or_else(|| {
        PackboyError::InvalidArchive(format!(
            "'{}' is not a recognized .part001 split volume series",
            any_part_path.display()
        ))
    })?;

    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let mut tmp = output_path.as_os_str().to_os_string();
    tmp.push(".join_tmp");
    let tmp_path = PathBuf::from(tmp);

    let mut total = 0u64;
    let res: Result<()> = (|| {
        let mut writer = BufWriter::with_capacity(512 * 1024, File::create(&tmp_path)?);
        for part in &parts {
            let mut reader = BufReader::with_capacity(512 * 1024, File::open(part)?);
            total += io::copy(&mut reader, &mut writer)?;
        }
        writer.flush()?;
        writer.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        Ok(())
    })();

    if let Err(err) = res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    fs::rename(&tmp_path, output_path)?;
    Ok(total)
}

/// RAII handle that transparently reassembles a `.part001` multi-volume series into a temporary
/// file (deleted automatically on drop), or borrows the single archive path directly with zero I/O.
pub struct ResolvedArchive {
    path: PathBuf,
    temp_file: Option<PathBuf>,
    pub total_bytes: u64,
    pub volume_count: usize,
}

impl ResolvedArchive {
    pub fn open(archive_path: &Path) -> Result<Self> {
        if let Some((base_path, parts)) = detect_split_series(archive_path) {
            let seq = TMP_JOIN_SEQ.fetch_add(1, Ordering::Relaxed);
            let base_name = base_path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "archive.pboy".into());
            let tmp_path = std::env::temp_dir().join(format!(
                "packboy_joined_{}_{}_{}",
                std::process::id(),
                seq,
                base_name
            ));
            let total_bytes = join_split_volumes(archive_path, &tmp_path)?;
            Ok(Self {
                path: tmp_path.clone(),
                temp_file: Some(tmp_path),
                total_bytes,
                volume_count: parts.len(),
            })
        } else {
            let total_bytes = fs::metadata(archive_path)?.len();
            Ok(Self {
                path: archive_path.to_path_buf(),
                temp_file: None,
                total_bytes,
                volume_count: 1,
            })
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ResolvedArchive {
    fn drop(&mut self) {
        if let Some(ref tmp) = self.temp_file {
            let _ = fs::remove_file(tmp);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn parse_byte_size_variants() {
        assert_eq!(parse_byte_size("4096").unwrap(), 4096);
        assert_eq!(parse_byte_size("64K").unwrap(), 65_536);
        assert_eq!(parse_byte_size("10M").unwrap(), 10 * 1024 * 1024);
        assert_eq!(parse_byte_size("2G").unwrap(), 2 * 1024 * 1024 * 1024);
        assert_eq!(parse_byte_size("1.5MB").unwrap(), 1_572_864);
        assert!(parse_byte_size("512").is_err());
        assert!(parse_byte_size("0M").is_err());
        assert!(parse_byte_size("abc").is_err());
    }

    #[test]
    fn split_and_join_roundtrip_bit_exact() {
        let tmp = TempDir::new().unwrap();
        let src = tmp.path().join("sample.pboy");
        let payload: Vec<u8> = (0..10_000usize).map(|i| ((i * 31) & 0xFF) as u8).collect();
        fs::write(&src, &payload).unwrap();

        let parts = split_archive_file(&src, 3072).unwrap();
        assert_eq!(parts.len(), 4);
        assert!(!src.exists());

        let joined = tmp.path().join("rebuilt.pboy");
        let n = join_split_volumes(&parts[0], &joined).unwrap();
        assert_eq!(n, payload.len() as u64);
        assert_eq!(fs::read(&joined).unwrap(), payload);
    }
}
