mod app;
mod config;
mod logo;
mod theme;
mod views;
mod worker;

use app::PackboyApp;
use iced::{window, Size};

fn main() -> iced::Result {
    // Ensure iced_winit's temporary boot window on Wayland carries our exact app_id so
    // GNOME Shell never flashes a generic gear ghost icon before mapping the main window.
    std::env::set_var("PACKBOY_APP_ID", "packboy");

    // Use low-power GPU preference for fast wgpu startup on Linux Wayland.
    if std::env::var_os("WGPU_POWER_PREFERENCE").is_none() {
        std::env::set_var("WGPU_POWER_PREFERENCE", "low");
    }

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
        .run_with(PackboyApp::new)
}
