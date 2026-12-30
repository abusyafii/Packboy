use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// High-level pipeline phase for live UI and CLI telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Scanning,
    Chunking,
    Compressing,
    WritingEcc,
    Finalizing,
    Verifying,
    Extracting,
    Repairing,
    Completed,
}

impl Stage {
    pub fn label(self) -> &'static str {
        match self {
            Stage::Scanning => "Scanning inputs",
            Stage::Chunking => "Chunking & deduplicating",
            Stage::Compressing => "Compressing superblocks",
            Stage::WritingEcc => "Encoding Reed-Solomon ECC",
            Stage::Finalizing => "Writing seekable index",
            Stage::Verifying => "Verifying BLAKE3 integrity",
            Stage::Extracting => "Extracting files",
            Stage::Repairing => "Self-healing with ECC",
            Stage::Completed => "Completed",
        }
    }
}

/// Real-time telemetry snapshot emitted during archive operations.
#[derive(Debug, Clone)]
pub struct ProgressSnapshot {
    pub stage: Stage,
    pub current_item: String,
    pub bytes_processed: u64,
    pub bytes_total: u64,
    pub bytes_written: u64,
    pub dedup_saved_bytes: u64,
    pub active_engine: String,
    pub chunks_total: u64,
    pub chunks_unique: u64,
    pub throughput_bps: f64,
    pub elapsed_ms: u64,
}

impl ProgressSnapshot {
    pub fn fraction(&self) -> f32 {
        if self.bytes_total == 0 {
            if self.stage == Stage::Completed {
                1.0
            } else {
                0.0
            }
        } else {
            (self.bytes_processed as f64 / self.bytes_total as f64).clamp(0.0, 1.0) as f32
        }
    }

    pub fn saved_percent(&self) -> f64 {
        if self.bytes_processed == 0 || self.bytes_written == 0 {
            0.0
        } else {
            let ratio = 1.0 - (self.bytes_written as f64 / self.bytes_processed as f64);
            (ratio * 100.0).clamp(-99.9, 99.99)
        }
    }
}

/// Cooperative cancellation token shared across worker threads.
#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<AtomicBool>);

static GLOBAL_INTERRUPT: AtomicBool = AtomicBool::new(false);

impl CancelToken {
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    /// Signals all active tokens to cancel (async-signal-safe for POSIX `SIGINT`/`SIGTERM`).
    pub fn trigger_global_interrupt() {
        GLOBAL_INTERRUPT.store(true, Ordering::SeqCst);
    }

    /// Resets the global interrupt flag (primarily for tests).
    pub fn reset_global_interrupt() {
        GLOBAL_INTERRUPT.store(false, Ordering::SeqCst);
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed) || GLOBAL_INTERRUPT.load(Ordering::Relaxed)
    }
}

/// Callback-based progress reporter with built-in elapsed timer.
#[derive(Clone)]
pub struct ProgressReporter {
    started: Instant,
    callback: Option<Arc<dyn Fn(ProgressSnapshot) + Send + Sync>>,
}

impl Default for ProgressReporter {
    fn default() -> Self {
        Self::noop()
    }
}

impl ProgressReporter {
    pub fn noop() -> Self {
        Self {
            started: Instant::now(),
            callback: None,
        }
    }

    pub fn new<F>(f: F) -> Self
    where
        F: Fn(ProgressSnapshot) + Send + Sync + 'static,
    {
        Self {
            started: Instant::now(),
            callback: Some(Arc::new(f)),
        }
    }

    pub fn emit(&self, mut snapshot: ProgressSnapshot) {
        let elapsed = self.started.elapsed();
        let secs = elapsed.as_secs_f64();
        snapshot.elapsed_ms = elapsed.as_millis() as u64;
        if secs > 0.001 && snapshot.bytes_processed > 0 {
            snapshot.throughput_bps = snapshot.bytes_processed as f64 / secs;
        }
        if let Some(cb) = &self.callback {
            cb(snapshot);
        }
    }
}

/// Formats byte counts into crisp human-readable units (e.g. `14.20 GB`).
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut val = bytes as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    if val >= 100.0 {
        format!("{val:.1} {}", UNITS[idx])
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

/// Formats a duration in milliseconds into a concise human-readable string (e.g. `< 1s`, `~14s`, `~2m 15s`).
pub fn format_duration_ms(ms: u64) -> String {
    if ms < 1_000 {
        return "< 1s".to_string();
    }
    let total_secs = ms.div_ceil(1_000);
    if total_secs < 60 {
        return format!("~{total_secs}s");
    }
    let mins = total_secs / 60;
    let secs = total_secs % 60;
    if mins < 60 {
        if secs == 0 {
            format!("~{mins}m")
        } else {
            format!("~{mins}m {secs}s")
        }
    } else {
        let hrs = mins / 60;
        let rem_mins = mins % 60;
        format!("~{hrs}h {rem_mins}m")
    }
}
