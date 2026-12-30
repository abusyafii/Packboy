use packboy_core::format::spec::{CompressionSummary, IntegrityReport};
use packboy_core::profile::{CompressOptions, ExtractOptions};
use packboy_core::progress::{CancelToken, ProgressReporter, ProgressSnapshot};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone)]
pub enum WorkerEvent {
    Progress(ProgressSnapshot),
    CompressDone(CompressionSummary),
    ExtractDone { file_count: usize, dest: PathBuf },
    VerifyDone(IntegrityReport),
    RepairDone(IntegrityReport),
    Failed(String),
}

pub struct ActiveJob {
    pub cancel: CancelToken,
    pub rx: Arc<Mutex<Receiver<WorkerEvent>>>,
}

impl ActiveJob {
    pub fn drain_events(&self) -> Vec<WorkerEvent> {
        let mut out = Vec::new();
        if let Ok(guard) = self.rx.lock() {
            while let Ok(ev) = guard.try_recv() {
                out.push(ev);
            }
        }
        out
    }
}

pub fn spawn_compress(
    inputs: Vec<PathBuf>,
    output: PathBuf,
    options: CompressOptions,
) -> ActiveJob {
    let cancel = CancelToken::new();
    let cancel_bg = cancel.clone();
    let (tx, rx) = mpsc::channel();
    let tx_prog = tx.clone();

    std::thread::spawn(move || {
        let reporter = ProgressReporter::new(move |snap| {
            let _ = tx_prog.send(WorkerEvent::Progress(snap));
        });
        match packboy_core::compress(&inputs, &output, &options, &reporter, &cancel_bg) {
            Ok(summary) => {
                let _ = tx.send(WorkerEvent::CompressDone(summary));
            }
            Err(err) => {
                let _ = tx.send(WorkerEvent::Failed(err.to_string()));
            }
        }
    });

    ActiveJob {
        cancel,
        rx: Arc::new(Mutex::new(rx)),
    }
}

pub fn spawn_extract(
    archive: PathBuf,
    dest: PathBuf,
    options: ExtractOptions,
) -> ActiveJob {
    let cancel = CancelToken::new();
    let cancel_bg = cancel.clone();
    let (tx, rx) = mpsc::channel();
    let tx_prog = tx.clone();

    std::thread::spawn(move || {
        let reporter = ProgressReporter::new(move |snap| {
            let _ = tx_prog.send(WorkerEvent::Progress(snap));
        });
        match packboy_core::extract_with_options(
            &archive,
            &dest,
            &options,
            &reporter,
            &cancel_bg,
        ) {
            Ok(file_count) => {
                let _ = tx.send(WorkerEvent::ExtractDone { file_count, dest });
            }
            Err(err) => {
                let _ = tx.send(WorkerEvent::Failed(err.to_string()));
            }
        }
    });

    ActiveJob {
        cancel,
        rx: Arc::new(Mutex::new(rx)),
    }
}

pub fn spawn_verify(archive: PathBuf, password: Option<String>) -> ActiveJob {
    let cancel = CancelToken::new();
    let cancel_bg = cancel.clone();
    let (tx, rx) = mpsc::channel();
    let tx_prog = tx.clone();

    std::thread::spawn(move || {
        let reporter = ProgressReporter::new(move |snap| {
            let _ = tx_prog.send(WorkerEvent::Progress(snap));
        });
        match packboy_core::verify_with_password(
            &archive,
            password.as_deref(),
            &reporter,
            &cancel_bg,
        ) {
            Ok(report) => {
                let _ = tx.send(WorkerEvent::VerifyDone(report));
            }
            Err(err) => {
                let _ = tx.send(WorkerEvent::Failed(err.to_string()));
            }
        }
    });

    ActiveJob {
        cancel,
        rx: Arc::new(Mutex::new(rx)),
    }
}

pub fn spawn_repair(archive: PathBuf, password: Option<String>) -> ActiveJob {
    let cancel = CancelToken::new();
    let cancel_bg = cancel.clone();
    let (tx, rx) = mpsc::channel();
    let tx_prog = tx.clone();

    std::thread::spawn(move || {
        let reporter = ProgressReporter::new(move |snap| {
            let _ = tx_prog.send(WorkerEvent::Progress(snap));
        });
        match packboy_core::repair_with_password(
            &archive,
            password.as_deref(),
            &reporter,
            &cancel_bg,
        ) {
            Ok(report) => {
                let _ = tx.send(WorkerEvent::RepairDone(report));
            }
            Err(err) => {
                let _ = tx.send(WorkerEvent::Failed(err.to_string()));
            }
        }
    });

    ActiveJob {
        cancel,
        rx: Arc::new(Mutex::new(rx)),
    }
}
