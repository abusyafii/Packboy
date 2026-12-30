use iced::widget::image;
use iced::{Element, Length};
use std::sync::OnceLock;

const ICON_64_RGBA: &[u8] = include_bytes!("../assets/icon_64.rgba");
const LOGO_52_RGBA: &[u8] = include_bytes!("../assets/logo_header_52.rgba");
const LOGO_128_RGBA: &[u8] = include_bytes!("../assets/logo_128.rgba");
const GEAR_64_RGBA: &[u8] = include_bytes!("../assets/gear_64.rgba");

static HEADER_LOGO_HANDLE: OnceLock<image::Handle> = OnceLock::new();
static LOGO_HANDLE: OnceLock<image::Handle> = OnceLock::new();
static GEAR_HANDLE: OnceLock<image::Handle> = OnceLock::new();

/// Exact full squircle Blood Monogram icon sized crisply for the top-left header (no bright border).
pub fn header_icon<'a, M: 'a>(px: f32) -> Element<'a, M> {
    let handle = HEADER_LOGO_HANDLE
        .get_or_init(|| image::Handle::from_rgba(52, 52, LOGO_52_RGBA.to_vec()))
        .clone();
    image::Image::new(handle)
        .width(Length::Fixed(px))
        .height(Length::Fixed(px))
        .filter_method(image::FilterMethod::Linear)
        .into()
}

/// Exact full squircle Blood Monogram icon for centered drop zones (1:1 identical to dock icon).
pub fn view<'a, M: 'a>(px: f32) -> Element<'a, M> {
    let handle = LOGO_HANDLE
        .get_or_init(|| image::Handle::from_rgba(128, 128, LOGO_128_RGBA.to_vec()))
        .clone();
    image::Image::new(handle)
        .width(Length::Fixed(px))
        .height(Length::Fixed(px))
        .filter_method(image::FilterMethod::Linear)
        .into()
}

/// Crisp minimalist gear icon for the top-right Settings button.
pub fn gear<'a, M: 'a>(px: f32) -> Element<'a, M> {
    let handle = GEAR_HANDLE
        .get_or_init(|| image::Handle::from_rgba(64, 64, GEAR_64_RGBA.to_vec()))
        .clone();
    image::Image::new(handle)
        .width(Length::Fixed(px))
        .height(Length::Fixed(px))
        .filter_method(image::FilterMethod::Linear)
        .into()
}

/// Embedded 64x64 RGBA window icon (1:1 identical to the Linux dock icon).
pub fn window_icon() -> Option<iced::window::Icon> {
    iced::window::icon::from_rgba(ICON_64_RGBA.to_vec(), 64, 64).ok()
}
