use clap::{Parser, Subcommand, ValueEnum};
use console::style;
use indicatif::{ProgressBar, ProgressStyle};
use packboy_core::format::spec::EntryKind;
use packboy_core::profile::{ArchiveFormat, CompressOptions, Profile};
use packboy_core::progress::{format_bytes, CancelToken, ProgressReporter, Stage};
use std::path::PathBuf;
use std::process::ExitCode;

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
}

impl From<CliProfile> for Profile {
    fn from(p: CliProfile) -> Self {
        match p {
            CliProfile::Fast => Profile::Fast,
            CliProfile::Balanced => Profile::Balanced,
            CliProfile::High => Profile::High,
            CliProfile::Ultra => Profile::Ultra,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliFormat {
    Pboy,
    TarZst,
    Zip,
}

impl From<CliFormat> for ArchiveFormat {
    fn from(f: CliFormat) -> Self {
        match f {
            CliFormat::Pboy => ArchiveFormat::Pboy,
            CliFormat::TarZst => ArchiveFormat::TarZst,
            CliFormat::Zip => ArchiveFormat::Zip,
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

        /// Compression profile (fast, balanced, high, ultra)
        #[arg(short, long, value_enum, default_value_t = CliProfile::Balanced)]
        profile: CliProfile,

        /// Archive container format (pboy, tar-zst, zip)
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
    },

    /// Extract files from a .pboy, .tar.zst, or .zip archive
    Extract {
        /// Archive file to extract
        archive: PathBuf,

        /// Destination directory (defaults to current directory)
        #[arg(short = 'C', long, default_value = ".")]
        dest: PathBuf,

        /// Extract only entries matching this path or substring (seekable on .pboy)
        #[arg(long)]
        only: Option<String>,
    },

    /// Inspect archive contents, dedup savings, and engine breakdown
    List {
        /// Archive file to inspect
        archive: PathBuf,

        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },

    /// Verify cryptographic BLAKE3 integrity of a .pboy archive
    Verify {
        /// Archive file to verify
        archive: PathBuf,
    },

    /// Self-heal a corrupted .pboy archive in-place using Reed-Solomon ECC parity
    Repair {
        /// Corrupted .pboy archive file to heal
        archive: PathBuf,
    },

    /// Estimate compressed output size quickly without writing an archive
    Estimate {
        /// Input files or directories to estimate
        #[arg(required = true)]
        inputs: Vec<PathBuf>,

        /// Compression profile (fast, balanced, high, ultra)
        #[arg(short, long, value_enum, default_value_t = CliProfile::Balanced)]
        profile: CliProfile,

        /// Archive container format (pboy, tar-zst, zip)
        #[arg(short, long, value_enum, default_value_t = CliFormat::Pboy)]
        format: CliFormat,

        /// Reed-Solomon ECC parity overhead percentage (0-25, .pboy only)
        #[arg(long, default_value_t = 0)]
        ecc: u8,
    },

    /// Benchmark all Packboy profiles against .tar.zst and .zip on your files
    Bench {
        /// Input files or directories to benchmark
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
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

fn run() -> packboy_core::error::Result<()> {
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
        } => {
            let inferred_fmt = format
                .map(ArchiveFormat::from)
                .or_else(|| output.as_deref().and_then(ArchiveFormat::from_path))
                .unwrap_or(ArchiveFormat::Pboy);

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
            };

            println!(
                "{} Compressing {} item(s) -> {} [{} · {}]",
                style("◈ Packboy").cyan().bold(),
                inputs.len(),
                style(out_path.display()).bold(),
                style(opts.profile.name()).green(),
                opts.format.extension()
            );

            let (pb, reporter) = make_progress_bar();
            let summary = packboy_core::compress(&inputs, &out_path, &opts, &reporter, &cancel)?;
            pb.finish_and_clear();

            println!();
            println!(
                "  {} {}",
                style("✓ Archive created:").green().bold(),
                out_path.display()
            );
            println!(
                "  {} {} -> {} ({} saved, {:.2}x ratio)",
                style("Size:").dim(),
                format_bytes(summary.original_bytes),
                style(format_bytes(summary.compressed_bytes)).green().bold(),
                style(format!("{:.1}%", summary.saved_percent())).emerald_or_green(),
                summary.ratio()
            );
            if summary.dedup_saved_bytes > 0 {
                println!(
                    "  {} {}",
                    style("Global Dedup Saved:").dim(),
                    style(format_bytes(summary.dedup_saved_bytes)).cyan()
                );
            }
            if summary.ecc_bytes > 0 {
                println!(
                    "  {} {} (Reed-Solomon self-healing enabled)",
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
        } => {
            println!(
                "{} Extracting {} -> {}",
                style("◈ Packboy").cyan().bold(),
                style(archive.display()).bold(),
                dest.display()
            );
            let (pb, reporter) = make_progress_bar();
            let count =
                packboy_core::extract(&archive, &dest, only.as_deref(), &reporter, &cancel)?;
            pb.finish_and_clear();
            println!(
                "  {} Extracted {} file(s) with bit-exact integrity verification.",
                style("✓").green().bold(),
                count
            );
        }

        Commands::List { archive, json } => {
            let overview = packboy_core::inspect(&archive)?;
            if json {
                let payload = serde_json::json!({
                    "format": overview.format.extension(),
                    "archive_bytes": overview.archive_bytes,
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
                "{} {} ({}, {})",
                style("◈ Archive:").cyan().bold(),
                archive.display(),
                overview.format.extension(),
                format_bytes(overview.archive_bytes)
            );
            if let Some(idx) = &overview.pboy_index {
                let saved = if idx.stats.total_raw_bytes > 0 {
                    (1.0 - (overview.archive_bytes as f64 / idx.stats.total_raw_bytes as f64))
                        * 100.0
                } else {
                    0.0
                };
                println!(
                    "  Profile: {} · Raw: {} · Saved: {:.1}% · Dedup: {} · ECC: {}%",
                    idx.profile.name(),
                    format_bytes(idx.stats.total_raw_bytes),
                    saved,
                    format_bytes(idx.stats.dedup_saved_bytes),
                    idx.ecc_percent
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

        Commands::Verify { archive } => {
            println!(
                "{} Verifying {}...",
                style("◈ Packboy").cyan().bold(),
                archive.display()
            );
            let (pb, reporter) = make_progress_bar();
            let report = packboy_core::verify(&archive, &reporter, &cancel)?;
            pb.finish_and_clear();

            if report.is_healthy() {
                println!(
                    "  {} Archive is 100% healthy ({}/{} superblocks BLAKE3 verified, ECC: {}).",
                    style("✓ VERIFIED:").green().bold(),
                    report.healthy_superblocks,
                    report.total_superblocks,
                    if report.ecc_enabled { "ON" } else { "OFF" }
                );
            } else {
                println!(
                    "  {} Corruption detected! Healthy: {}, Corrupted: {}, Unrecoverable: {}",
                    style("✗ DAMAGED:").red().bold(),
                    report.healthy_superblocks,
                    report.corrupted_superblocks,
                    report.unrecoverable_superblocks
                );
                for line in &report.details {
                    println!("    • {line}");
                }
                if report.corrupted_superblocks > report.unrecoverable_superblocks {
                    println!(
                        "  {} Run `packboy repair {}` to self-heal using Reed-Solomon ECC!",
                        style("Tip:").cyan().bold(),
                        archive.display()
                    );
                }
                return Err(packboy_core::error::PackboyError::CorruptionDetected {
                    corrupted_blocks: report.corrupted_superblocks,
                    recoverable: report.corrupted_superblocks - report.unrecoverable_superblocks,
                });
            }
        }

        Commands::Repair { archive } => {
            println!(
                "{} Running Reed-Solomon self-healing on {}...",
                style("◈ Packboy").cyan().bold(),
                archive.display()
            );
            let (pb, reporter) = make_progress_bar();
            let report = packboy_core::repair(&archive, &reporter, &cancel)?;
            pb.finish_and_clear();

            for line in &report.details {
                println!("  • {line}");
            }
            if report.is_healthy() {
                println!(
                    "  {} Archive is healthy! Repaired {} superblock(s) ({} shard(s)).",
                    style("✓ HEALED:").green().bold(),
                    report.repaired_superblocks,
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
        } => {
            let opts = CompressOptions {
                profile: profile.into(),
                format: format.into(),
                ecc_percent: ecc.min(25),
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
