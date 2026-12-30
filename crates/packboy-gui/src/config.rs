use packboy_core::profile::{ArchiveFormat, Profile};
use std::fs;
use std::path::PathBuf;

/// Persistent user settings stored in `~/.config/packboy/settings.conf`.
#[derive(Debug, Clone)]
pub struct AppSettings {
    pub default_profile: Profile,
    pub default_format: ArchiveFormat,
    /// 0 = Auto (all available CPU cores).
    pub threads: usize,
    /// Soft streaming memory budget in MiB.
    pub max_memory_mb: usize,
    /// Reed-Solomon ECC parity overhead percentage when ECC is enabled (5, 10, or 15).
    pub ecc_percent: u8,
    pub enable_dedup: bool,
    pub verify_after_write: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            default_profile: Profile::Balanced,
            default_format: ArchiveFormat::Pboy,
            threads: 0,
            max_memory_mb: 512,
            ecc_percent: 5,
            enable_dedup: true,
            verify_after_write: true,
        }
    }
}

impl AppSettings {
    fn config_path() -> Option<PathBuf> {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
        Some(base.join("packboy").join("settings.conf"))
    }

    pub fn load() -> Self {
        let mut s = Self::default();
        let Some(path) = Self::config_path() else {
            return s;
        };
        let Ok(text) = fs::read_to_string(&path) else {
            return s;
        };
        for line in text.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let k = k.trim();
            let v = v.trim();
            match k {
                "default_profile" => {
                    s.default_profile = match v {
                        "Fast" => Profile::Fast,
                        "High" => Profile::High,
                        "Ultra" => Profile::Ultra,
                        _ => Profile::Balanced,
                    };
                }
                "default_format" => {
                    s.default_format = match v {
                        "tar.zst" => ArchiveFormat::TarZst,
                        "zip" => ArchiveFormat::Zip,
                        _ => ArchiveFormat::Pboy,
                    };
                }
                "threads" => {
                    if let Ok(n) = v.parse::<usize>() {
                        s.threads = n.min(64);
                    }
                }
                "max_memory_mb" => {
                    if let Ok(n) = v.parse::<usize>() {
                        s.max_memory_mb = n.clamp(128, 8192);
                    }
                }
                "ecc_percent" => {
                    if let Ok(n) = v.parse::<u8>() {
                        s.ecc_percent = n.clamp(1, 25);
                    }
                }
                "enable_dedup" => {
                    s.enable_dedup = v != "false";
                }
                "verify_after_write" => {
                    s.verify_after_write = v != "false";
                }
                _ => {}
            }
        }
        s
    }

    pub fn save(&self) {
        let Some(path) = Self::config_path() else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let body = format!(
            "default_profile={}\ndefault_format={}\nthreads={}\nmax_memory_mb={}\necc_percent={}\nenable_dedup={}\nverify_after_write={}\n",
            self.default_profile.name(),
            self.default_format.extension(),
            self.threads,
            self.max_memory_mb,
            self.ecc_percent,
            self.enable_dedup,
            self.verify_after_write,
        );
        let _ = fs::write(path, body);
    }
}
