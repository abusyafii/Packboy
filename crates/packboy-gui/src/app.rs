use crate::config::AppSettings;
use crate::theme;
use crate::views;
use crate::worker::{self, ActiveJob, WorkerEvent};
use iced::widget::{column, container};
use iced::{Element, Event, Length, Subscription, Task, Theme};
use packboy_core::format::spec::{CompressionSummary, IntegrityReport};
use packboy_core::profile::{ArchiveFormat, CompressOptions, Profile};
use packboy_core::progress::ProgressSnapshot;
use packboy_core::{ArchiveOverview, SizeEstimate};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Compress,
    Extract,
    Verify,
    Settings,
}

#[derive(Debug, Clone)]
pub struct StagedItem {
    pub path: PathBuf,
    pub name: String,
    pub size: u64,
    pub is_dir: bool,
}

#[derive(Debug, Clone)]
pub enum Message {
    SwitchTab(Tab),
    ToggleSettings,
    DragHovered(bool),
    FileDropped(PathBuf),

    // Settings messages
    SetThreads(usize),
    SetMaxMemoryMb(usize),
    SetEccPercent(u8),
    SetDefaultProfile(Profile),
    SetDefaultFormat(ArchiveFormat),
    SetEnableDedup(bool),
    ResetSettings,

    // Compress tab
    PickFiles,
    PickFolder,
    FilesPicked(Option<Vec<PathBuf>>),
    FolderPicked(Option<PathBuf>),
    RemoveStaged(usize),
    ClearStaged,
    SelectProfile(Profile),
    SelectFormat(ArchiveFormat),
    ToggleEcc(bool),
    ToggleVerifyAfter(bool),
    PickOutputPath,
    OutputPathPicked(Option<PathBuf>),
    EstimateReady(u64, Option<SizeEstimate>),
    StartCompress,
    ResetCompressView,
    InspectPath(PathBuf),

    // Extract tab
    PickExtractArchive,
    ExtractArchivePicked(Option<PathBuf>),
    ExtractFilterChanged(String),
    PickExtractDest,
    ExtractDestPicked(Option<PathBuf>),
    StartExtract,

    // Verify & Repair tab
    PickVerifyArchive,
    VerifyArchivePicked(Option<PathBuf>),
    StartVerify,
    StartRepair,

    // Shared job controls
    CancelJob,
    Tick,
}

pub struct PackboyApp {
    pub tab: Tab,
    pub previous_tab: Tab,
    pub drag_hovered: bool,
    pub settings: AppSettings,

    // Compress state
    pub staged_items: Vec<StagedItem>,
    pub profile: Profile,
    pub format: ArchiveFormat,
    pub ecc_enabled: bool,
    pub verify_after_write: bool,
    pub output_path: Option<PathBuf>,
    pub last_summary: Option<CompressionSummary>,

    // Live output size & time estimator
    pub estimate_seq: u64,
    pub estimating: bool,
    pub size_estimate: Option<SizeEstimate>,

    // Extract state
    pub extract_archive: Option<PathBuf>,
    pub inspected_archive: Option<ArchiveOverview>,
    pub extract_filter: String,
    pub extract_dest: Option<PathBuf>,
    pub extract_done_message: Option<String>,

    // Verify & Repair state
    pub verify_archive: Option<PathBuf>,
    pub integrity_report: Option<IntegrityReport>,

    // Shared background job state
    pub active_job: Option<ActiveJob>,
    pub live_progress: Option<ProgressSnapshot>,
    pub error_message: Option<String>,
}

impl PackboyApp {
    pub fn new() -> (Self, Task<Message>) {
        let settings = AppSettings::load();
        let profile = settings.default_profile;
        let format = settings.default_format;
        let verify_after_write = settings.verify_after_write;

        (
            Self {
                tab: Tab::Compress,
                previous_tab: Tab::Compress,
                drag_hovered: false,
                settings,
                staged_items: Vec::new(),
                profile,
                format,
                ecc_enabled: false,
                verify_after_write,
                output_path: None,
                last_summary: None,
                estimate_seq: 0,
                estimating: false,
                size_estimate: None,
                extract_archive: None,
                inspected_archive: None,
                extract_filter: String::new(),
                extract_dest: None,
                extract_done_message: None,
                verify_archive: None,
                integrity_report: None,
                active_job: None,
                live_progress: None,
                error_message: None,
            },
            Task::none(),
        )
    }

    pub fn theme(&self) -> Theme {
        theme::graphene_theme()
    }

    pub fn subscription(&self) -> Subscription<Message> {
        let dnd = iced::event::listen_with(|event, _status, _id| match event {
            Event::Window(iced::window::Event::FileHovered(_)) => Some(Message::DragHovered(true)),
            Event::Window(iced::window::Event::FilesHoveredLeft) => {
                Some(Message::DragHovered(false))
            }
            Event::Window(iced::window::Event::FileDropped(path)) => {
                Some(Message::FileDropped(path))
            }
            _ => None,
        });

        if self.active_job.is_some() {
            let ticker = iced::time::every(Duration::from_millis(50)).map(|_| Message::Tick);
            Subscription::batch([dnd, ticker])
        } else {
            dnd
        }
    }

    fn build_compress_options(&self) -> CompressOptions {
        CompressOptions {
            profile: self.profile,
            format: self.format,
            ecc_percent: if self.ecc_enabled && self.format == ArchiveFormat::Pboy {
                self.settings.ecc_percent
            } else {
                0
            },
            threads: self.settings.threads,
            max_memory_bytes: self.settings.max_memory_mb * 1024 * 1024,
            verify_after_write: self.verify_after_write,
            enable_dedup: self.settings.enable_dedup,
        }
    }

    fn trigger_estimate(&mut self) -> Task<Message> {
        self.estimate_seq = self.estimate_seq.wrapping_add(1);
        let seq = self.estimate_seq;

        if self.staged_items.is_empty() {
            self.estimating = false;
            self.size_estimate = None;
            return Task::none();
        }

        self.estimating = true;
        let inputs: Vec<PathBuf> = self.staged_items.iter().map(|i| i.path.clone()).collect();
        let opts = self.build_compress_options();

        Task::perform(
            async move {
                let res = tokio::task::spawn_blocking(move || {
                    packboy_core::estimate_compressed_size(&inputs, &opts).ok()
                })
                .await
                .ok()
                .flatten();
                (seq, res)
            },
            |(seq, est)| Message::EstimateReady(seq, est),
        )
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::SwitchTab(tab) => {
                if self.active_job.is_none() {
                    if self.tab != Tab::Settings {
                        self.previous_tab = self.tab;
                    }
                    self.tab = tab;
                    self.error_message = None;
                }
            }
            Message::ToggleSettings => {
                if self.active_job.is_none() {
                    if self.tab == Tab::Settings {
                        self.tab = self.previous_tab;
                    } else {
                        self.previous_tab = self.tab;
                        self.tab = Tab::Settings;
                    }
                }
            }
            Message::SetThreads(n) => {
                self.settings.threads = n;
                self.settings.save();
                return self.trigger_estimate();
            }
            Message::SetMaxMemoryMb(mb) => {
                self.settings.max_memory_mb = mb;
                self.settings.save();
            }
            Message::SetEccPercent(pct) => {
                self.settings.ecc_percent = pct;
                self.settings.save();
                return self.trigger_estimate();
            }
            Message::SetDefaultProfile(p) => {
                self.settings.default_profile = p;
                self.profile = p;
                self.settings.save();
                return self.trigger_estimate();
            }
            Message::SetDefaultFormat(f) => {
                self.settings.default_format = f;
                self.format = f;
                self.settings.save();
                return self.trigger_estimate();
            }
            Message::SetEnableDedup(v) => {
                self.settings.enable_dedup = v;
                self.settings.save();
                return self.trigger_estimate();
            }
            Message::ResetSettings => {
                self.settings = AppSettings::default();
                self.profile = self.settings.default_profile;
                self.format = self.settings.default_format;
                self.verify_after_write = self.settings.verify_after_write;
                self.settings.save();
                return self.trigger_estimate();
            }
            Message::DragHovered(hovered) => {
                self.drag_hovered = hovered;
            }
            Message::FileDropped(path) => {
                self.drag_hovered = false;
                self.error_message = None;
                if self.active_job.is_some() {
                    return Task::none();
                }
                match self.tab {
                    Tab::Compress | Tab::Settings => {
                        self.tab = Tab::Compress;
                        self.last_summary = None;
                        self.stage_path(path);
                        return self.trigger_estimate();
                    }
                    Tab::Extract => {
                        self.load_extract_archive(path);
                    }
                    Tab::Verify => {
                        self.verify_archive = Some(path);
                        self.integrity_report = None;
                    }
                }
            }
            Message::PickFiles => {
                return Task::perform(
                    async {
                        rfd::AsyncFileDialog::new()
                            .set_title("Select Files to Compress")
                            .pick_files()
                            .await
                            .map(|list| list.into_iter().map(|h| h.path().to_path_buf()).collect())
                    },
                    Message::FilesPicked,
                );
            }
            Message::PickFolder => {
                return Task::perform(
                    async {
                        rfd::AsyncFileDialog::new()
                            .set_title("Select Folder to Compress")
                            .pick_folder()
                            .await
                            .map(|h| h.path().to_path_buf())
                    },
                    Message::FolderPicked,
                );
            }
            Message::FilesPicked(Some(paths)) => {
                self.last_summary = None;
                self.error_message = None;
                for p in paths {
                    self.stage_path(p);
                }
                return self.trigger_estimate();
            }
            Message::FilesPicked(None) => {}
            Message::FolderPicked(Some(path)) => {
                self.last_summary = None;
                self.error_message = None;
                self.stage_path(path);
                return self.trigger_estimate();
            }
            Message::FolderPicked(None) => {}
            Message::RemoveStaged(idx) => {
                if idx < self.staged_items.len() {
                    self.staged_items.remove(idx);
                    return self.trigger_estimate();
                }
            }
            Message::ClearStaged => {
                self.staged_items.clear();
                self.output_path = None;
                self.error_message = None;
                return self.trigger_estimate();
            }
            Message::SelectProfile(p) => {
                self.profile = p;
                return self.trigger_estimate();
            }
            Message::SelectFormat(f) => {
                self.format = f;
                if let Some(out) = &self.output_path {
                    self.output_path = Some(replace_archive_ext(out, f));
                }
                return self.trigger_estimate();
            }
            Message::ToggleEcc(v) => {
                self.ecc_enabled = v;
                return self.trigger_estimate();
            }
            Message::ToggleVerifyAfter(v) => {
                self.verify_after_write = v;
                self.settings.verify_after_write = v;
                self.settings.save();
            }
            Message::EstimateReady(seq, est) => {
                if seq == self.estimate_seq {
                    self.estimating = false;
                    self.size_estimate = est;
                }
            }
            Message::PickOutputPath => {
                let ext = self.format.extension().to_string();
                let default_name = self
                    .staged_items
                    .first()
                    .map(|i| format!("{}.{ext}", i.name))
                    .unwrap_or_else(|| format!("archive.{ext}"));
                return Task::perform(
                    async move {
                        rfd::AsyncFileDialog::new()
                            .set_title("Save Compressed Archive")
                            .set_file_name(&default_name)
                            .save_file()
                            .await
                            .map(|h| h.path().to_path_buf())
                    },
                    Message::OutputPathPicked,
                );
            }
            Message::OutputPathPicked(Some(path)) => {
                if let Some(fmt) = ArchiveFormat::from_path(&path) {
                    self.format = fmt;
                }
                self.output_path = Some(path);
                return self.trigger_estimate();
            }
            Message::OutputPathPicked(None) => {}
            Message::StartCompress => {
                if self.staged_items.is_empty() || self.active_job.is_some() {
                    return Task::none();
                }
                self.error_message = None;
                self.last_summary = None;

                let inputs: Vec<PathBuf> =
                    self.staged_items.iter().map(|i| i.path.clone()).collect();
                let out_path = self
                    .output_path
                    .clone()
                    .unwrap_or_else(|| default_output_for(&inputs[0], self.format));

                let opts = self.build_compress_options();
                self.active_job = Some(worker::spawn_compress(inputs, out_path, opts));
            }
            Message::ResetCompressView => {
                self.last_summary = None;
                self.live_progress = None;
                self.error_message = None;
            }
            Message::InspectPath(path) => {
                self.tab = Tab::Extract;
                self.load_extract_archive(path);
            }
            Message::PickExtractArchive => {
                return Task::perform(
                    async {
                        rfd::AsyncFileDialog::new()
                            .set_title("Open Archive")
                            .add_filter("Archives", &["pboy", "zst", "zip"])
                            .pick_file()
                            .await
                            .map(|h| h.path().to_path_buf())
                    },
                    Message::ExtractArchivePicked,
                );
            }
            Message::ExtractArchivePicked(Some(path)) => {
                self.load_extract_archive(path);
            }
            Message::ExtractArchivePicked(None) => {}
            Message::ExtractFilterChanged(val) => {
                self.extract_filter = val;
            }
            Message::PickExtractDest => {
                return Task::perform(
                    async {
                        rfd::AsyncFileDialog::new()
                            .set_title("Choose Extraction Folder")
                            .pick_folder()
                            .await
                            .map(|h| h.path().to_path_buf())
                    },
                    Message::ExtractDestPicked,
                );
            }
            Message::ExtractDestPicked(Some(dir)) => {
                self.extract_dest = Some(dir);
            }
            Message::ExtractDestPicked(None) => {}
            Message::StartExtract => {
                let Some(archive) = self.extract_archive.clone() else {
                    return Task::none();
                };
                if self.active_job.is_some() {
                    return Task::none();
                }
                self.error_message = None;
                self.extract_done_message = None;

                let dest = self.extract_dest.clone().unwrap_or_else(|| {
                    archive
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .to_path_buf()
                });
                let filter = if self.extract_filter.trim().is_empty() {
                    None
                } else {
                    Some(self.extract_filter.trim().to_string())
                };
                self.active_job = Some(worker::spawn_extract(archive, dest, filter));
            }
            Message::PickVerifyArchive => {
                return Task::perform(
                    async {
                        rfd::AsyncFileDialog::new()
                            .set_title("Select .pboy Archive")
                            .add_filter("Packboy Archive", &["pboy"])
                            .pick_file()
                            .await
                            .map(|h| h.path().to_path_buf())
                    },
                    Message::VerifyArchivePicked,
                );
            }
            Message::VerifyArchivePicked(Some(path)) => {
                self.verify_archive = Some(path);
                self.integrity_report = None;
                self.error_message = None;
            }
            Message::VerifyArchivePicked(None) => {}
            Message::StartVerify => {
                if let Some(path) = self.verify_archive.clone() {
                    if self.active_job.is_none() {
                        self.error_message = None;
                        self.integrity_report = None;
                        self.active_job = Some(worker::spawn_verify(path));
                    }
                }
            }
            Message::StartRepair => {
                if let Some(path) = self.verify_archive.clone() {
                    if self.active_job.is_none() {
                        self.error_message = None;
                        self.active_job = Some(worker::spawn_repair(path));
                    }
                }
            }
            Message::CancelJob => {
                if let Some(job) = &self.active_job {
                    job.cancel.cancel();
                }
            }
            Message::Tick => {
                let events = self
                    .active_job
                    .as_ref()
                    .map(|j| j.drain_events())
                    .unwrap_or_default();
                for ev in events {
                    match ev {
                        WorkerEvent::Progress(snap) => {
                            self.live_progress = Some(snap);
                        }
                        WorkerEvent::CompressDone(summary) => {
                            self.last_summary = Some(summary);
                            self.active_job = None;
                            self.live_progress = None;
                        }
                        WorkerEvent::ExtractDone { file_count, dest } => {
                            self.extract_done_message = Some(format!(
                                "Extracted {file_count} file(s) to {}",
                                dest.display()
                            ));
                            self.active_job = None;
                            self.live_progress = None;
                        }
                        WorkerEvent::VerifyDone(report) | WorkerEvent::RepairDone(report) => {
                            self.integrity_report = Some(report);
                            self.active_job = None;
                            self.live_progress = None;
                        }
                        WorkerEvent::Failed(msg) => {
                            self.error_message = Some(msg);
                            self.active_job = None;
                            self.live_progress = None;
                        }
                    }
                }
            }
        }
        Task::none()
    }

    pub fn view(&self) -> Element<'_, Message> {
        let is_busy = self.active_job.is_some();
        let show_gear = !is_busy
            && matches!(
                self.tab,
                Tab::Compress | Tab::Extract | Tab::Verify | Tab::Settings
            )
            && self.last_summary.is_none();
        let header = views::header::view(self.tab, is_busy, show_gear);
        let body = match self.tab {
            Tab::Compress => views::compress::view(self),
            Tab::Extract => views::extract::view(self),
            Tab::Verify => views::verify::view(self),
            Tab::Settings => views::settings::view(self),
        };

        column![
            header,
            container(body)
                .width(Length::Fill)
                .height(Length::Fill)
                .style(theme::workspace_style),
        ]
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    }

    fn stage_path(&mut self, path: PathBuf) {
        if self.staged_items.iter().any(|i| i.path == path) {
            return;
        }
        let Ok(meta) = fs::metadata(&path) else {
            return;
        };
        let is_dir = meta.is_dir();
        let size = if is_dir {
            dir_size_fast(&path)
        } else {
            meta.len()
        };
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());

        self.staged_items.push(StagedItem {
            path,
            name,
            size,
            is_dir,
        });
    }

    fn load_extract_archive(&mut self, path: PathBuf) {
        self.error_message = None;
        self.extract_done_message = None;
        self.extract_filter.clear();
        match packboy_core::inspect(&path) {
            Ok(overview) => {
                self.extract_archive = Some(path);
                self.inspected_archive = Some(overview);
            }
            Err(err) => {
                self.extract_archive = Some(path);
                self.inspected_archive = None;
                self.error_message = Some(err.to_string());
            }
        }
    }
}

fn dir_size_fast(dir: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    let mut visited = 0usize;
    while let Some(cur) = stack.pop() {
        if let Ok(rd) = fs::read_dir(&cur) {
            for entry in rd.flatten() {
                visited += 1;
                if visited > 50_000 {
                    return total;
                }
                if let Ok(m) = entry.metadata() {
                    if m.is_file() {
                        total += m.len();
                    } else if m.is_dir() {
                        stack.push(entry.path());
                    }
                }
            }
        }
    }
    total
}

fn default_output_for(first_input: &Path, format: ArchiveFormat) -> PathBuf {
    let parent = first_input.parent().unwrap_or_else(|| Path::new("."));
    let name = first_input
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive".into());
    parent.join(format!("{name}.{}", format.extension()))
}

fn replace_archive_ext(path: &Path, format: ArchiveFormat) -> PathBuf {
    let s = path.to_string_lossy();
    let stripped = s
        .strip_suffix(".tar.zst")
        .or_else(|| s.strip_suffix(".pboy"))
        .or_else(|| s.strip_suffix(".zip"))
        .unwrap_or(&s);
    PathBuf::from(format!("{stripped}.{}", format.extension()))
}
