use crate::error::{PackboyError, Result};
use crate::filter::{rel_path_to_unix, InputFilter};
use crate::format::spec::EntryKind;
use crate::format::writer::sanitize_rel_path;
use crate::profile::ArchiveFormat;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::Path;
use walkdir::WalkDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum DiffStatus {
    Added,
    Removed,
    Modified,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffEntry {
    pub path: String,
    pub status: DiffStatus,
    pub old_size: Option<u64>,
    pub new_size: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct DiffOptions {
    pub archive_password: Option<String>,
    pub target_password: Option<String>,
    pub exclude_patterns: Vec<String>,
    pub respect_gitignore: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArchiveDiff {
    pub added: Vec<DiffEntry>,
    pub removed: Vec<DiffEntry>,
    pub modified: Vec<DiffEntry>,
    pub unchanged_count: usize,
    pub total_old_bytes: u64,
    pub total_new_bytes: u64,
}

impl ArchiveDiff {
    pub fn is_identical(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.modified.is_empty()
    }
}

#[derive(Debug, Clone)]
struct FileMetaSnap {
    size: u64,
    blake3: Option<[u8; 32]>,
}

fn single_root_prefix(paths: impl Iterator<Item = impl AsRef<str>>) -> Option<String> {
    let mut prefix: Option<String> = None;
    for p in paths {
        let s = p.as_ref();
        let first = s.split('/').next()?;
        if !s.contains('/') {
            return None;
        }
        match &prefix {
            None => prefix = Some(first.to_string()),
            Some(prev) if prev == first => {}
            Some(_) => return None,
        }
    }
    prefix
}

fn hash_file_blake3(path: &Path) -> Result<[u8; 32]> {
    let mut reader = BufReader::with_capacity(256 * 1024, File::open(path)?);
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

fn snapshot_archive(
    archive_path: &Path,
    password: Option<&str>,
) -> Result<BTreeMap<String, FileMetaSnap>> {
    let overview = crate::inspect_with_password(archive_path, password)?;
    let is_pboy = overview.format == ArchiveFormat::Pboy;
    let mut map = BTreeMap::new();
    for e in overview.entries {
        if e.kind == EntryKind::File {
            map.insert(
                e.path,
                FileMetaSnap {
                    size: e.size,
                    blake3: if is_pboy { Some(e.blake3) } else { None },
                },
            );
        }
    }
    Ok(map)
}

fn snapshot_fs_target(
    target: &Path,
    forced_root: Option<&str>,
    exclude_patterns: &[String],
    respect_gitignore: bool,
) -> Result<BTreeMap<String, FileMetaSnap>> {
    let mut map = BTreeMap::new();
    if !target.exists() {
        return Err(PackboyError::InvalidPath(target.to_path_buf()));
    }
    let default_root = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "target".into());

    if target.is_file() {
        let name = forced_root.unwrap_or(&default_root);
        let size = fs::metadata(target)?.len();
        let hash = hash_file_blake3(target)?;
        map.insert(
            sanitize_rel_path(Path::new(name))?,
            FileMetaSnap {
                size,
                blake3: Some(hash),
            },
        );
        return Ok(map);
    }

    let root_label = forced_root.unwrap_or(&default_root);
    let mut filter = InputFilter::new(exclude_patterns, respect_gitignore);
    filter.load_gitignore_in(target, "");

    let mut walker = WalkDir::new(target).follow_links(false).into_iter();
    while let Some(entry_res) = walker.next() {
        let entry = entry_res.map_err(|e| {
            PackboyError::Io(std::io::Error::new(
                std::io::ErrorKind::Other,
                e.to_string(),
            ))
        })?;
        let path = entry.path();
        let rel = path.strip_prefix(target).unwrap_or(path);
        let rel_unix = rel_path_to_unix(rel);
        let is_dir = entry.file_type().is_dir();

        if !rel_unix.is_empty() && filter.is_excluded(&rel_unix, is_dir) {
            if is_dir {
                walker.skip_current_dir();
            }
            continue;
        }
        if is_dir {
            filter.load_gitignore_in(path, &rel_unix);
        } else if entry.file_type().is_file() {
            let combined = Path::new(root_label).join(rel);
            let archive_path = sanitize_rel_path(&combined)?;
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            let hash = hash_file_blake3(path)?;
            map.insert(
                archive_path,
                FileMetaSnap {
                    size,
                    blake3: Some(hash),
                },
            );
        }
    }

    Ok(map)
}

/// Compares `archive_path` against `target_path` (either a directory/file on disk or another archive).
pub fn diff_archive(
    archive_path: &Path,
    target_path: &Path,
    options: &DiffOptions,
) -> Result<ArchiveDiff> {
    let old_map = snapshot_archive(archive_path, options.archive_password.as_deref())?;

    let target_is_archive =
        target_path.is_file() && ArchiveFormat::from_path(target_path).is_some();

    let new_map = if target_is_archive {
        let raw_new = snapshot_archive(
            target_path,
            options
                .target_password
                .as_deref()
                .or(options.archive_password.as_deref()),
        )?;
        // If both archives have a single top-level root folder with different names, normalize new -> old root.
        let old_root = single_root_prefix(old_map.keys());
        let new_root = single_root_prefix(raw_new.keys());
        if let (Some(oroot), Some(nroot)) = (old_root, new_root) {
            if oroot != nroot {
                raw_new
                    .into_iter()
                    .map(|(k, v)| {
                        let replaced = k
                            .strip_prefix(&format!("{nroot}/"))
                            .map(|rest| format!("{oroot}/{rest}"))
                            .unwrap_or(k);
                        (replaced, v)
                    })
                    .collect()
            } else {
                raw_new
            }
        } else {
            raw_new
        }
    } else {
        let forced_root = if target_path.is_dir() {
            single_root_prefix(old_map.keys())
        } else {
            None
        };
        snapshot_fs_target(
            target_path,
            forced_root.as_deref(),
            &options.exclude_patterns,
            options.respect_gitignore,
        )?
    };

    let mut all_paths: BTreeSet<String> = BTreeSet::new();
    for k in old_map.keys() {
        all_paths.insert(k.clone());
    }
    for k in new_map.keys() {
        all_paths.insert(k.clone());
    }

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();
    let mut unchanged_count = 0usize;

    let total_old_bytes: u64 = old_map.values().map(|v| v.size).sum();
    let total_new_bytes: u64 = new_map.values().map(|v| v.size).sum();

    for path in all_paths {
        match (old_map.get(&path), new_map.get(&path)) {
            (None, Some(new_m)) => {
                added.push(DiffEntry {
                    path,
                    status: DiffStatus::Added,
                    old_size: None,
                    new_size: Some(new_m.size),
                });
            }
            (Some(old_m), None) => {
                removed.push(DiffEntry {
                    path,
                    status: DiffStatus::Removed,
                    old_size: Some(old_m.size),
                    new_size: None,
                });
            }
            (Some(old_m), Some(new_m)) => {
                let changed = if let (Some(h1), Some(h2)) = (old_m.blake3, new_m.blake3) {
                    h1 != h2
                } else {
                    old_m.size != new_m.size
                };
                if changed {
                    modified.push(DiffEntry {
                        path,
                        status: DiffStatus::Modified,
                        old_size: Some(old_m.size),
                        new_size: Some(new_m.size),
                    });
                } else {
                    unchanged_count += 1;
                }
            }
            (None, None) => {}
        }
    }

    Ok(ArchiveDiff {
        added,
        removed,
        modified,
        unchanged_count,
        total_old_bytes,
        total_new_bytes,
    })
}
