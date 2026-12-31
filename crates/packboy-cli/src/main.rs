use clap::{Parser, Subcommand, ValueEnum};
use console::style;
use indicatif::{ProgressBar, ProgressStyle};
use packboy_core::format::spec::EntryKind;
use packboy_core::profile::{
    ArchiveFormat, CompressOptions, ExtractOptions, OverwritePolicy, Profile,
};
use packboy_core::progress::{format_bytes, CancelToken, ProgressReporter, Stage};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Parser)]
#[command(
    name = "packboy",
    version,
    about = "Packboy — Hyper-adaptive lossless file compressor for Linux",
    long_about = "Packboy compresses large files and directories into ultra-compact lossless archives\n\
                  using global FastCDC deduplication, semantic pre-conditioning, CM-Singularity\n\
                  context-mixing, BLAKE3 integrity checks, and optional Reed-Solomon ECC self-healing."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliProfile {
    Fast,
    Balanced,
    High,
    Ultra,
    Extreme,
}

impl From<CliProfile> for Profile {
    fn from(p: CliProfile) -> Self {
        match p {
            CliProfile::Fast => Profile::Fast,
            CliProfile::Balanced => Profile::Balanced,
            CliProfile::High => Profile::High,
            CliProfile::Ultra => Profile::Ultra,
            CliProfile::Extreme => Profile::Extreme,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliFormat {
    Pboy,
    TarZst,
    TarGz,
    TarXz,
    Zip,
}

impl From<CliFormat> for ArchiveFormat {
    fn from(f: CliFormat) -> Self {
        match f {
            CliFormat::Pboy => ArchiveFormat::Pboy,
            CliFormat::TarZst => ArchiveFormat::TarZst,
            CliFormat::TarGz => ArchiveFormat::TarGz,
            CliFormat::TarXz => ArchiveFormat::TarXz,
            CliFormat::Zip => ArchiveFormat::Zip,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliOverwrite {
    Overwrite,
    Skip,
    Rename,
}

impl From<CliOverwrite> for OverwritePolicy {
    fn from(o: CliOverwrite) -> Self {
        match o {
            CliOverwrite::Overwrite => OverwritePolicy::Overwrite,
            CliOverwrite::Skip => OverwritePolicy::Skip,
            CliOverwrite::Rename => OverwritePolicy::Rename,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Compress one or more files or folders into an archive
    Compress {
        /// Input files or directories to compress
        #[arg(required = true)]
        inputs: Vec<PathBuf>,

        /// Output archive path (defaults to <first-input>.pboy)
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Compression profile (fast, balanced, high, ultra, extreme)
        #[arg(short, long, value_enum, default_value_t = CliProfile::Balanced)]
        profile: CliProfile,

        /// Archive container format (pboy, tar-zst, tar-gz, tar-xz, zip)
        #[arg(short, long, value_enum)]
        format: Option<CliFormat>,

        /// Reed-Solomon ECC parity overhead percentage for self-healing (0-25, .pboy only)
        #[arg(long, default_value_t = 0)]
        ecc: u8,

        /// Number of worker threads (0 = auto)
        #[arg(short = 'j', long, default_value_t = 0)]
        threads: usize,

        /// Maximum streaming memory budget in MiB
        #[arg(long, default_value_t = 512)]
        max_mem_mb: usize,

        /// Skip post-write BLAKE3 verification pass
        #[arg(long)]
        no_verify: bool,

        /// Disable global FastCDC deduplication
        #[arg(long)]
        no_dedup: bool,

        /// Encrypt the .pboy archive (Argon2id + XChaCha20-Poly1305; hides filenames & metadata)
        #[arg(short = 'e', long)]
        encrypt: bool,

        /// Encryption password (prefer interactive prompt, --password-file, or PACKBOY_PASSWORD env)
        #[arg(long)]
        password: Option<String>,

        /// Read encryption password from a file (first line, trailing newline trimmed)
        #[arg(long)]
        password_file: Option<PathBuf>,

        /// Exclude files or directories matching glob patterns (repeatable, e.g. -x 'target/' -x '*.tmp')
        #[arg(short = 'x', long = "exclude")]
        exclude: Vec<String>,

        /// Respect .gitignore rules inside input directories
        #[arg(long)]
        gitignore: bool,

        /// Split output archive into multi-volume parts (e.g. 500M, 2G, 64K)
        #[arg(long)]
        split: Option<String>,

        /// Create an incremental delta .pboy snapshot referencing an existing full base .pboy archive
        #[arg(long)]
        base: Option<PathBuf>,

        /// Password for an encrypted --base archive (defaults to --password when omitted)
        #[arg(long)]
        base_password: Option<String>,
    },

    /// Extract files from a .pboy, .tar.zst, .tar.gz, .tar.xz, or .zip archive (supports .part001)
    Extract {
        /// Archive file to extract (or first .part001 split volume)
        archive: PathBuf,

        /// Destination directory (defaults to current directory)
        #[arg(short = 'C', long, default_value = ".")]
        dest: PathBuf,

        /// Extract only entries matching this path or substring (seekable on .pboy)
        #[arg(long)]
        only: Option<String>,

        /// How to handle files that already exist at the destination (overwrite, skip, rename)
        #[arg(long, value_enum, default_value_t = CliOverwrite::Overwrite)]
        on_conflict: CliOverwrite,

        /// Password for encrypted .pboy archives (or set PACKBOY_PASSWORD env)
        #[arg(long)]
        password: Option<String>,

        /// Read decryption password from a file
        #[arg(long)]
        password_file: Option<PathBuf>,

        /// Base full .pboy archive required when extracting an incremental delta .pboy snapshot
        #[arg(long)]
        base: Option<PathBuf>,

        /// Password for an encrypted --base archive (defaults to --password when omitted)
        #[arg(long)]
        base_password: Option<String>,
    },

    /// Inspect archive contents, dedup savings, and engine breakdown
    List {
        /// Archive file to inspect
        archive: PathBuf,

        /// Emit structured JSON output
        #[arg(long)]
        json: bool,

        /// Password for encrypted .pboy archives (or set PACKBOY_PASSWORD env)
        #[arg(long)]
        password: Option<String>,

        /// Read decryption password from a file
        #[arg(long)]
        password_file: Option<PathBuf>,
    },

    /// Verify cryptographic BLAKE3 integrity of a .pboy archive
    Verify {
        /// Archive file to verify
        archive: PathBuf,

        /// Full deep verification: decrypt, decompress, revert transforms, and verify raw BLAKE3 of every superblock in RAM
        #[arg(long)]
        deep: bool,

        /// Password for encrypted .pboy archives (or set PACKBOY_PASSWORD env)
        #[arg(long)]
        password: Option<String>,

        /// Read decryption password from a file
        #[arg(long)]
        password_file: Option<PathBuf>,
    },

    /// Self-heal a corrupted .pboy archive in-place using Reed-Solomon ECC parity
    Repair {
        /// Corrupted .pboy archive file to heal
        archive: PathBuf,

        /// Password for encrypted .pboy archives (or set PACKBOY_PASSWORD env)
        #[arg(long)]
        password: Option<String>,

        /// Read decryption password from a file
        #[arg(long)]
        password_file: Option<PathBuf>,
    },

    /// Estimate compressed output size quickly without writing an archive
    Estimate {
        /// Input files or directories to estimate
        #[arg(required = true)]
        inputs: Vec<PathBuf>,

        /// Compression profile (fast, balanced, high, ultra, extreme)
        #[arg(short, long, value_enum, default_value_t = CliProfile::Balanced)]
        profile: CliProfile,

        /// Archive container format (pboy, tar-zst, zip)
        #[arg(short, long, value_enum, default_value_t = CliFormat::Pboy)]
        format: CliFormat,

        /// Reed-Solomon ECC parity overhead percentage (0-25, .pboy only)
        #[arg(long, default_value_t = 0)]
        ecc: u8,

        /// Exclude files or directories matching glob patterns (repeatable)
        #[arg(short = 'x', long = "exclude")]
        exclude: Vec<String>,

        /// Respect .gitignore rules inside input directories
        #[arg(long)]
        gitignore: bool,
    },

    /// Benchmark all Packboy profiles against .tar.zst and .zip on your files
    Bench {
        /// Input files or directories to benchmark
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
    },

    /// Compare an archive against a folder/file on disk or another archive
    Diff {
        /// Baseline archive to compare from
        archive: PathBuf,

        /// Target directory, file, or second archive to compare against
        target: PathBuf,

        /// Emit structured JSON output
        #[arg(long)]
        json: bool,

        /// Password for the baseline encrypted .pboy archive
        #[arg(long)]
        password: Option<String>,

        /// Password for the target encrypted .pboy archive (when comparing two archives)
        #[arg(long)]
        target_password: Option<String>,

        /// Exclude globs when comparing against a folder on disk
        #[arg(short = 'x', long = "exclude")]
        exclude: Vec<String>,

        /// Respect .gitignore when comparing against a folder on disk
        #[arg(long)]
        gitignore: bool,
    },

    /// Join multi-volume .part001/.part002/... split volumes back into a single archive file
    Join {
        /// First volume (or any volume) of the .part001 split series
        first_part: PathBuf,

        /// Output path for the reassembled archive (defaults to stripping .partNNN)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

fn make_progress_bar() -> (ProgressBar, ProgressReporter) {
    let pb = ProgressBar::new(100);
    pb.set_style(
        ProgressStyle::with_template(
            "{spinner:.cyan} [{elapsed_precise}] [{bar:32.emerald/dim}] {percent:>3}% | {msg}",
        )
        .unwrap()
        .progress_chars("━╸─"),
    );
    let pb_clone = pb.clone();
    let reporter = ProgressReporter::new(move |snap| {
        if snap.bytes_total > 0 {
            pb_clone.set_length(snap.bytes_total);
            pb_clone.set_position(snap.bytes_processed.min(snap.bytes_total));
        }
        let speed = if snap.throughput_bps > 0.0 {
            format!("{}/s", format_bytes(snap.throughput_bps as u64))
        } else {
            "...".into()
        };
        let dedup = if snap.dedup_saved_bytes > 0 {
            format!(" · dedup -{}", format_bytes(snap.dedup_saved_bytes))
        } else {
            String::new()
        };
        pb_clone.set_message(format!(
            "{} [{}] {}{}",
            snap.stage.label(),
            snap.active_engine,
            speed,
            dedup
        ));
        if snap.stage == Stage::Completed {
            pb_clone.finish_and_clear();
        }
    });
    (pb, reporter)
}

fn read_password_file(path: &std::path::Path) -> packboy_core::error::Result<String> {
    let raw = std::fs::read_to_string(path)?;
    let trimmed = raw
        .lines()
        .next()
        .unwrap_or_default()
        .trim_end_matches(['\r', '\n'])
        .to_string();
    if trimmed.is_empty() {
        return Err(packboy_core::error::PackboyError::Crypto(format!(
            "password file '{}' is empty",
            path.display()
        )));
    }
    Ok(trimmed)
}

fn resolve_compress_password(
    encrypt: bool,
    password: Option<String>,
    password_file: Option<PathBuf>,
) -> packboy_core::error::Result<Option<String>> {
    if let Some(pw) = password {
        if pw.is_empty() {
            return Err(packboy_core::error::PackboyError::Crypto(
                "encryption password cannot be empty".into(),
            ));
        }
        return Ok(Some(pw));
    }
    if let Some(pf) = password_file {
        return Ok(Some(read_password_file(&pf)?));
    }
    if !encrypt {
        return Ok(None);
    }
    if let Ok(env_pw) = std::env::var("PACKBOY_PASSWORD") {
        if !env_pw.is_empty() {
            return Ok(Some(env_pw));
        }
    }
    let pw = rpassword::prompt_password("Enter encryption password: ")?;
    if pw.is_empty() {
        return Err(packboy_core::error::PackboyError::Crypto(
            "encryption password cannot be empty".into(),
        ));
    }
    let confirm = rpassword::prompt_password("Confirm encryption password: ")?;
    if pw != confirm {
        return Err(packboy_core::error::PackboyError::Crypto(
            "passwords do not match".into(),
        ));
    }
    Ok(Some(pw))
}

fn resolve_open_password(
    archive: &std::path::Path,
    password: Option<String>,
    password_file: Option<PathBuf>,
) -> packboy_core::error::Result<Option<String>> {
    if let Some(pw) = password {
        return Ok(Some(pw));
    }
    if let Some(pf) = password_file {
        return Ok(Some(read_password_file(&pf)?));
    }
    if let Ok(probe) = packboy_core::peek_archive(archive) {
        if probe.encrypted {
            if let Ok(env_pw) = std::env::var("PACKBOY_PASSWORD") {
                if !env_pw.is_empty() {
                    return Ok(Some(env_pw));
                }
            }
            let prompt = format!("Password for {}: ", archive.display());
            let pw = rpassword::prompt_password(prompt)?;
            return Ok(Some(pw));
        }
    }
    Ok(None)
}

#[cfg(unix)]
fn install_signal_handlers() {
    static SIG_COUNT: AtomicUsize = AtomicUsize::new(0);
    extern "C" {
        fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
        fn _exit(status: i32) -> !;
    }
    extern "C" fn on_signal(_sig: i32) {
        let count = SIG_COUNT.fetch_add(1, Ordering::SeqCst);
        CancelToken::trigger_global_interrupt();
        if count >= 1 {
            // Second Ctrl+C forces immediate exit with standard 130 code.
            unsafe { _exit(130) };
        }
    }
    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;
    unsafe {
        signal(SIGINT, on_signal);
        signal(SIGTERM, on_signal);
    }
}

#[cfg(not(unix))]
fn install_signal_handlers() {}

fn run() -> packboy_core::error::Result<()> {
    install_signal_handlers();
    let cli = Cli::parse();
    let cancel = CancelToken::new();

    match cli.command {
        Commands::Compress {
            inputs,
            output,
            profile,
            format,
            ecc,
            threads,
            max_mem_mb,
            no_verify,
            no_dedup,
            encrypt,
            password,
            password_file,
            exclude,
            gitignore,
            split,
            base,
            base_password,
        } => {
            let inferred_fmt = format
                .map(ArchiveFormat::from)
                .or_else(|| output.as_deref().and_then(ArchiveFormat::from_path))
                .unwrap_or(ArchiveFormat::Pboy);

            let wants_encryption = encrypt || password.is_some() || password_file.is_some();
            if wants_encryption && inferred_fmt != ArchiveFormat::Pboy {
                return Err(packboy_core::error::PackboyError::Crypto(
                    "authenticated encryption is only supported for native .pboy archives".into(),
                ));
            }
            let resolved_pw = resolve_compress_password(encrypt, password, password_file)?;
            let split_volume_bytes = match split {
                Some(s) => Some(packboy_core::split::parse_byte_size(&s)?),
                None => None,
            };

            let out_path = output.unwrap_or_else(|| {
                let first = inputs[0]
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "archive".into());
                PathBuf::from(format!("{first}.{}", inferred_fmt.extension()))
            });

            let opts = CompressOptions {
                profile: profile.into(),
                format: inferred_fmt,
                ecc_percent: ecc.min(25),
                threads,
                max_memory_bytes: max_mem_mb.max(32) * 1024 * 1024,
                verify_after_write: !no_verify,
                enable_dedup: !no_dedup,
                password: resolved_pw,
                exclude_patterns: exclude,
                respect_gitignore: gitignore,
                split_volume_bytes,
                base_archive: base,
                base_password,
            };

            println!(
                "{} Compressing {} item(s) -> {} [{} · {}{}{}]",
                style("◈ Packboy").cyan().bold(),
                inputs.len(),
                style(out_path.display()).bold(),
                style(opts.profile.name()).green(),
                opts.format.extension(),
                if opts.password.is_some() {
                    " · Encrypted"
                } else {
                    ""
                },
                if opts.base_archive.is_some() {
                    " · Delta"
                } else {
                    ""
                }
            );

            let (pb, reporter) = make_progress_bar();
            let summary = packboy_core::compress(&inputs, &out_path, &opts, &reporter, &cancel)?;
            pb.finish_and_clear();

            println!();
            println!(
                "  {} {}",
                style("✓ Archive created:").green().bold(),
                summary.output_path.display()
            );
            if !summary.volume_paths.is_empty() {
                println!(
                    "  {} {} volume(s) ({} .. {})",
                    style("Split Volumes:").dim(),
                    summary.volume_paths.len(),
                    summary.volume_paths.first().unwrap().display(),
                    summary.volume_paths.last().unwrap().display()
                );
            }
            println!(
                "  {} {} -> {} ({} saved, {:.2}x ratio)",
                style("Size:").dim(),
                format_bytes(summary.original_bytes),
                style(format_bytes(summary.compressed_bytes)).green().bold(),
                style(format!("{:.1}%", summary.saved_percent())).emerald_or_green(),
                summary.ratio()
            );
            if summary.base_reused_bytes > 0 {
                println!(
                    "  {} {} (reused directly from base archive)",
                    style("Delta Base Reused:").dim(),
                    style(format_bytes(summary.base_reused_bytes)).cyan()
                );
            }
            if summary.dedup_saved_bytes > 0 {
                println!(
                    "  {} {}",
                    style("Global Dedup Saved:").dim(),
                    style(format_bytes(summary.dedup_saved_bytes)).cyan()
                );
            }
            if summary.encrypted {
                println!(
                    "  {} {}",
                    style("Encryption:").dim(),
                    style("Argon2id + XChaCha20-Poly1305 (filenames & metadata hidden)").cyan()
                );
            }
            if summary.ecc_bytes > 0 {
                println!(
                    "  {} {} (Reed-Solomon self-healing for blocks + header/footer/trailer)",
                    style("ECC Parity:").dim(),
                    format_bytes(summary.ecc_bytes)
                );
            }
            if !summary.codec_usage.is_empty() {
                let engines: Vec<String> = summary
                    .codec_usage
                    .iter()
                    .map(|(k, v)| format!("{k} ({})", format_bytes(*v)))
                    .collect();
                println!("  {} {}", style("Engines:").dim(), engines.join(", "));
            }
            let verified_label = if summary.verified {
                style("BLAKE3 Verified ✓").green().to_string()
            } else {
                style("Skipped").yellow().to_string()
            };
            println!(
                "  {} {} file(s) · {} superblock(s) · {:.2}s · {}",
                style("Summary:").dim(),
                summary.file_count,
                summary.superblock_count,
                summary.elapsed_ms as f64 / 1000.0,
                verified_label
            );
        }

        Commands::Extract {
            archive,
            dest,
            only,
            on_conflict,
            password,
            password_file,
            base,
            base_password,
        } => {
            let resolved_pw = resolve_open_password(&archive, password, password_file)?;
            println!(
                "{} Extracting {} -> {}",
                style("◈ Packboy").cyan().bold(),
                style(archive.display()).bold(),
                dest.display()
            );
            let (pb, reporter) = make_progress_bar();
            let opts = ExtractOptions {
                only_filter: only,
                password: resolved_pw,
                overwrite: on_conflict.into(),
                base_archive: base,
                base_password,
                ..Default::default()
            };
            let count = packboy_core::extract_with_options(
                &archive,
                &dest,
                &opts,
                &reporter,
                &cancel,
            )?;
            pb.finish_and_clear();
            println!(
                "  {} Extracted {} file(s) with bit-exact integrity verification.",
                style("✓").green().bold(),
                count
            );
        }

        Commands::List {
            archive,
            json,
            password,
            password_file,
        } => {
            let resolved_pw = resolve_open_password(&archive, password, password_file)?;
            let overview =
                packboy_core::inspect_with_password(&archive, resolved_pw.as_deref())?;
            if json {
                let payload = serde_json::json!({
                    "format": overview.format.extension(),
                    "archive_bytes": overview.archive_bytes,
                    "encrypted": overview.encrypted,
                    "is_delta": overview.is_delta,
                    "delta_base_hint": overview.delta_base_hint,
                    "delta_base_reused_bytes": overview.delta_base_reused_bytes,
                    "entry_count": overview.entries.len(),
                    "entries": overview.entries.iter().map(|e| serde_json::json!({
                        "path": e.path,
                        "kind": format!("{:?}", e.kind),
                        "size": e.size,
                    })).collect::<Vec<_>>(),
                });
                println!("{}", serde_json::to_string_pretty(&payload).unwrap());
                return Ok(());
            }

            println!(
                "{} {} ({}, {}{}{})",
                style("◈ Archive:").cyan().bold(),
                archive.display(),
                overview.format.extension(),
                format_bytes(overview.archive_bytes),
                if overview.encrypted { ", Encrypted" } else { "" },
                if overview.is_delta { ", Delta" } else { "" }
            );
            if overview.is_delta {
                println!(
                    "  Delta Base: {} · Reused from base: {}",
                    overview.delta_base_hint.as_deref().unwrap_or("unknown"),
                    format_bytes(overview.delta_base_reused_bytes)
                );
            }
            if let Some(idx) = &overview.pboy_index {
                let saved = if idx.stats.total_raw_bytes > 0 {
                    (1.0 - (overview.archive_bytes as f64 / idx.stats.total_raw_bytes as f64))
                        * 100.0
                } else {
                    0.0
                };
                println!(
                    "  Profile: {} · Raw: {} · Saved: {:.1}% · Dedup: {} · ECC: {}% · Encrypted: {}",
                    idx.profile.name(),
                    format_bytes(idx.stats.total_raw_bytes),
                    saved,
                    format_bytes(idx.stats.dedup_saved_bytes),
                    idx.ecc_percent,
                    if overview.encrypted { "YES" } else { "NO" }
                );
                if !idx.stats.codec_usage.is_empty() {
                    let engines: Vec<String> = idx
                        .stats
                        .codec_usage
                        .iter()
                        .map(|(k, v)| format!("{k}: {}", format_bytes(*v)))
                        .collect();
                    println!("  Engines: {}", engines.join(" | "));
                }
            }
            println!();
            println!("{:<10} {:>12}  {}", "TYPE", "SIZE", "PATH");
            println!("{}", "─".repeat(64));
            for e in &overview.entries {
                let kind = match e.kind {
                    EntryKind::Directory => "DIR",
                    EntryKind::File => "FILE",
                    EntryKind::Symlink => "LINK",
                };
                println!("{:<10} {:>12}  {}", kind, format_bytes(e.size), e.path);
            }
        }

        Commands::Verify {
            archive,
            deep,
            password,
            password_file,
        } => {
            let resolved_pw = resolve_open_password(&archive, password, password_file)?;
            println!(
                "{} {} {}...",
                style("◈ Packboy").cyan().bold(),
                if deep {
                    "Deep verifying (full in-memory decode + BLAKE3)"
                } else {
                    "Verifying"
                },
                archive.display()
            );
            let (pb, reporter) = make_progress_bar();
            let report = if deep {
                packboy_core::verify_deep(
                    &archive,
                    resolved_pw.as_deref(),
                    &reporter,
                    &cancel,
                )?
            } else {
                packboy_core::verify_with_password(
                    &archive,
                    resolved_pw.as_deref(),
                    &reporter,
                    &cancel,
                )?
            };
            pb.finish_and_clear();

            if report.is_healthy() {
                println!(
                    "  {} Archive is 100% healthy ({}/{} superblocks{} + header/footer/trailer BLAKE3 verified, ECC: {}, Encrypted: {}).",
                    style("✓ VERIFIED:").green().bold(),
                    report.healthy_superblocks,
                    report.total_superblocks,
                    if deep { " deep-decoded" } else { "" },
                    if report.ecc_enabled { "ON" } else { "OFF" },
                    if report.encrypted { "YES" } else { "NO" }
                );
            } else {
                let meta_issues = usize::from(!report.header_valid)
                    + usize::from(!report.footer_valid)
                    + usize::from(!report.trailer_valid);
                println!(
                    "  {} Corruption detected! Healthy blocks: {}/{}, Corrupted blocks: {}, Metadata issues: {}, Unrecoverable: {}",
                    style("✗ DAMAGED:").red().bold(),
                    report.healthy_superblocks,
                    report.total_superblocks,
                    report.corrupted_superblocks,
                    meta_issues,
                    report.unrecoverable_superblocks
                );
                for line in &report.details {
                    println!("    • {line}");
                }
                let recoverable_total =
                    (report.corrupted_superblocks - report.unrecoverable_superblocks) + meta_issues;
                if recoverable_total > 0 && report.ecc_enabled {
                    println!(
                        "  {} Run `packboy repair {}` to self-heal using Reed-Solomon ECC!",
                        style("Tip:").cyan().bold(),
                        archive.display()
                    );
                }
                return Err(packboy_core::error::PackboyError::CorruptionDetected {
                    corrupted_blocks: report.corrupted_superblocks + meta_issues,
                    recoverable: recoverable_total,
                });
            }
        }

        Commands::Repair {
            archive,
            password,
            password_file,
        } => {
            let resolved_pw = resolve_open_password(&archive, password, password_file)?;
            println!(
                "{} Running Reed-Solomon self-healing on {}...",
                style("◈ Packboy").cyan().bold(),
                archive.display()
            );
            let (pb, reporter) = make_progress_bar();
            let report = packboy_core::repair_with_password(
                &archive,
                resolved_pw.as_deref(),
                &reporter,
                &cancel,
            )?;
            pb.finish_and_clear();

            for line in &report.details {
                println!("  • {line}");
            }
            if report.is_healthy() {
                println!(
                    "  {} Archive is healthy! Repaired {} superblock(s), {} metadata block(s) ({} shard(s)).",
                    style("✓ HEALED:").green().bold(),
                    report.repaired_superblocks,
                    report.metadata_repaired,
                    report.repaired_shards
                );
            } else {
                return Err(packboy_core::error::PackboyError::EccRecoveryFailed(
                    format!(
                        "{} superblock(s) exceeded ECC recovery capacity",
                        report.unrecoverable_superblocks
                    ),
                ));
            }
        }

        Commands::Estimate {
            inputs,
            profile,
            format,
            ecc,
            exclude,
            gitignore,
        } => {
            let opts = CompressOptions {
                profile: profile.into(),
                format: format.into(),
                ecc_percent: ecc.min(25),
                exclude_patterns: exclude,
                respect_gitignore: gitignore,
                ..Default::default()
            };
            let est = packboy_core::estimate_compressed_size(&inputs, &opts)?;
            let prefix = if est.is_exact { "" } else { "~" };
            println!(
                "Packboy Estimate [{} | .{} | ECC {}%]",
                opts.profile.name(),
                opts.format.extension(),
                opts.ecc_percent
            );
            println!(
                "  Original:  {} ({} file(s))",
                format_bytes(est.original_bytes),
                est.file_count
            );
            println!(
                "  Estimated: {}{} ({:.1}% saved, {:.2}x ratio)",
                prefix,
                format_bytes(est.estimated_bytes),
                est.saved_percent(),
                est.ratio()
            );
            println!(
                "  Est. Time: {}",
                packboy_core::progress::format_duration_ms(est.estimated_duration_ms)
            );
        }

        Commands::Bench { inputs } => {
            println!(
                "{} Running Packboy compression benchmark on {} input(s)...",
                style("◈ Packboy").cyan().bold(),
                inputs.len()
            );
            let rows = packboy_core::benchmark_inputs(&inputs)?;
            println!();
            println!(
                "{:<26} {:>11} {:>8} {:>8} {:>9} {:>9}  {}",
                "MODE", "OUTPUT", "SAVED", "RATIO", "COMP", "EXTR", "ENGINES"
            );
            println!("{}", "─".repeat(94));
            for r in &rows {
                println!(
                    "{:<26} {:>11} {:>7.1}% {:>7.2}x {:>7}ms {:>7}ms  {}",
                    r.label,
                    format_bytes(r.compressed_bytes),
                    r.saved_percent(),
                    r.ratio(),
                    r.compress_ms,
                    r.extract_ms,
                    r.primary_engines
                );
            }
        }

        Commands::Diff {
            archive,
            target,
            json,
            password,
            target_password,
            exclude,
            gitignore,
        } => {
            let resolved_pw = resolve_open_password(&archive, password, None)?;
            let resolved_target_pw = if target.is_file()
                && ArchiveFormat::from_path(&target).is_some()
            {
                resolve_open_password(&target, target_password, None)?
            } else {
                target_password
            };

            let diff_opts = packboy_core::diff::DiffOptions {
                archive_password: resolved_pw,
                target_password: resolved_target_pw,
                exclude_patterns: exclude,
                respect_gitignore: gitignore,
            };
            let diff = packboy_core::diff::diff_archive(&archive, &target, &diff_opts)?;

            if json {
                println!("{}", serde_json::to_string_pretty(&diff).unwrap());
                return Ok(());
            }

            println!(
                "{} Diff {}  <->  {}",
                style("◈ Packboy").cyan().bold(),
                archive.display(),
                target.display()
            );
            if diff.is_identical() {
                println!(
                    "  {} 100% identical ({} unchanged file(s), {}).",
                    style("✓ IDENTICAL:").green().bold(),
                    diff.unchanged_count,
                    format_bytes(diff.total_old_bytes)
                );
                return Ok(());
            }

            println!(
                "  Added: {} · Modified: {} · Removed: {} · Unchanged: {}",
                style(diff.added.len()).green().bold(),
                style(diff.modified.len()).yellow().bold(),
                style(diff.removed.len()).red().bold(),
                diff.unchanged_count
            );
            println!();
            for e in &diff.added {
                println!(
                    "  {} {} ({})",
                    style("+").green().bold(),
                    e.path,
                    format_bytes(e.new_size.unwrap_or(0))
                );
            }
            for e in &diff.modified {
                println!(
                    "  {} {} ({} -> {})",
                    style("~").yellow().bold(),
                    e.path,
                    format_bytes(e.old_size.unwrap_or(0)),
                    format_bytes(e.new_size.unwrap_or(0))
                );
            }
            for e in &diff.removed {
                println!(
                    "  {} {} ({})",
                    style("-").red().bold(),
                    e.path,
                    format_bytes(e.old_size.unwrap_or(0))
                );
            }
        }

        Commands::Join { first_part, output } => {
            let out_path = match output {
                Some(p) => p,
                None => {
                    let (base, _) = packboy_core::split::detect_split_series(&first_part)
                        .ok_or_else(|| {
                            packboy_core::error::PackboyError::InvalidArchive(format!(
                                "'{}' is not a recognized .part001 split volume series",
                                first_part.display()
                            ))
                        })?;
                    base
                }
            };
            let bytes = packboy_core::split::join_split_volumes(&first_part, &out_path)?;
            println!(
                "  {} Joined split volumes -> {} ({})",
                style("✓").green().bold(),
                out_path.display(),
                format_bytes(bytes)
            );
        }
    }

    Ok(())
}

trait ColorExt {
    fn emerald_or_green(self) -> console::StyledObject<String>;
}

impl ColorExt for console::StyledObject<String> {
    fn emerald_or_green(self) -> console::StyledObject<String> {
        self.green().bold()
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{} {err}", style("Error:").red().bold());
            ExitCode::FAILURE
        }
    }
}
