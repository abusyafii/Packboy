mod app;
mod config;
mod explorer;
mod logo;
mod theme;
mod views;
mod worker;

use app::PackboyApp;
use iced::{window, Size};
use std::path::PathBuf;

fn parse_launch_paths() -> Vec<PathBuf> {
    std::env::args_os()
        .skip(1)
        .filter_map(|arg| {
            let s = arg.to_string_lossy();
            if s.starts_with('-') {
                return None;
            }
            if let Some(uri_path) = s.strip_prefix("file://") {
                Some(PathBuf::from(percent_decode(uri_path)))
            } else {
                Some(PathBuf::from(arg))
            }
        })
        .collect()
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn main() -> iced::Result {
    // Ensure iced_winit's temporary boot window on Wayland carries our exact app_id so
    // GNOME Shell never flashes a generic gear ghost icon before mapping the main window.
    std::env::set_var("PACKBOY_APP_ID", "packboy");

    // Use low-power GPU preference for fast wgpu startup on Linux Wayland.
    if std::env::var_os("WGPU_POWER_PREFERENCE").is_none() {
        std::env::set_var("WGPU_POWER_PREFERENCE", "low");
    }

    let launch_paths = parse_launch_paths();

    iced::application("Packboy", PackboyApp::update, PackboyApp::view)
        .subscription(PackboyApp::subscription)
        .theme(PackboyApp::theme)
        .window(window::Settings {
            size: Size::new(1060.0, 620.0),
            min_size: Some(Size::new(940.0, 540.0)),
            icon: logo::window_icon(),
            platform_specific: window::settings::PlatformSpecific {
                application_id: "packboy".to_string(),
                ..Default::default()
            },
            ..Default::default()
        })
        .run_with(move || PackboyApp::new_with_args(launch_paths))
}
