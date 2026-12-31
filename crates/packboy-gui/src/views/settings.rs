use crate::app::{Message, PackboyApp};
use crate::theme;
use iced::widget::{
    button, column, container, horizontal_rule, row, scrollable, text, text_input, toggler,
    tooltip, Space,
};
use iced::{Alignment, Element, Length};
use packboy_core::profile::{ArchiveFormat, Profile};

pub fn view<'a>(app: &'a PackboyApp) -> Element<'a, Message> {
    let s = &app.settings;
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);

    // 1. Worker Threads selector
    let mut thread_pills = row![].spacing(6);
    for (val, label) in [
        (0usize, format!("Auto ({cores})")),
        (1, "1".to_string()),
        (2, "2".to_string()),
        (4, "4".to_string()),
        (8, "8".to_string()),
    ] {
        thread_pills = thread_pills.push(
            button(text(label).size(12))
                .padding([6, 12])
                .style(theme::pill_button(s.threads == val))
                .on_press(Message::SetThreads(val)),
        );
    }

    // 2. Streaming Memory Budget selector
    let mut mem_pills = row![].spacing(6);
    for &(mb, label) in &[
        (256usize, "256 MB"),
        (512, "512 MB"),
        (1024, "1 GB"),
        (2048, "2 GB"),
    ] {
        mem_pills = mem_pills.push(
            button(text(label).size(12))
                .padding([6, 12])
                .style(theme::pill_button(s.max_memory_mb == mb))
                .on_press(Message::SetMaxMemoryMb(mb)),
        );
    }

    // 3. ECC Parity Percentage selector
    let mut ecc_pills = row![].spacing(6);
    for &pct in &[5u8, 10, 15] {
        ecc_pills = ecc_pills.push(
            button(text(format!("{pct}%")).size(12))
                .padding([6, 14])
                .style(theme::pill_button(s.ecc_percent == pct))
                .on_press(Message::SetEccPercent(pct)),
        );
    }

    // 4. Default Profile selector
    let mut profile_pills = row![].spacing(6);
    for p in Profile::ALL {
        let btn = button(text(p.name()).size(12))
            .padding([6, 13])
            .style(theme::pill_button(s.default_profile == p))
            .on_press(Message::SetDefaultProfile(p));
        profile_pills = profile_pills.push(
            tooltip(
                btn,
                container(text(crate::views::compress::profile_tooltip(p)).size(11).color(theme::TEXT_PRIMARY))
                    .padding([6, 10])
                    .style(theme::tooltip_style),
                tooltip::Position::Top,
            )
            .gap(6),
        );
    }

    // 5. Default Format selector
    let mut format_pills = row![].spacing(6);
    for f in ArchiveFormat::ALL {
        let btn = button(text(format!(".{}", f.extension())).size(12))
            .padding([6, 12])
            .style(theme::pill_button(s.default_format == f))
            .on_press(Message::SetDefaultFormat(f));
        format_pills = format_pills.push(
            tooltip(
                btn,
                container(text(crate::views::compress::format_tooltip(f)).size(11).color(theme::TEXT_PRIMARY))
                    .padding([6, 10])
                    .style(theme::tooltip_style),
                tooltip::Position::Top,
            )
            .gap(6),
        );
    }

    let settings_body = column![
        text("Settings").size(17).color(theme::TEXT_PRIMARY),
        text("Changes are saved automatically to ~/.config/packboy/settings.conf")
            .size(12)
            .color(theme::TEXT_MUTED),
        Space::with_height(4),
        setting_row(
            "Worker Threads",
            "Parallel superblock compression threads",
            thread_pills.into(),
        ),
        setting_row(
            "Streaming Memory Budget",
            "Soft RAM cap when compressing multi-GB files",
            mem_pills.into(),
        ),
        setting_row(
            "Reed-Solomon ECC Parity",
            "Parity overhead when Self-Healing ECC is enabled",
            ecc_pills.into(),
        ),
        setting_row(
            "Default Profile",
            "Initial compression profile on startup",
            profile_pills.into(),
        ),
        setting_row(
            "Default Format",
            "Initial container format on startup",
            format_pills.into(),
        ),
        setting_row(
            "Global FastCDC Deduplication",
            "Eliminates duplicate chunks across files and large offsets (.pboy)",
            toggler(s.enable_dedup)
                .on_toggle(Message::SetEnableDedup)
                .size(18)
                .style(theme::matte_toggler_style)
                .into(),
        ),
        setting_row(
            "Verify BLAKE3 After Write",
            "Run cryptographic integrity check immediately after compression",
            toggler(s.verify_after_write)
                .on_toggle(Message::ToggleVerifyAfter)
                .size(18)
                .style(theme::matte_toggler_style)
                .into(),
        ),
        setting_row(
            "Respect .gitignore Files",
            "Skip ignored files and build directories when compressing folders",
            toggler(s.respect_gitignore)
                .on_toggle(Message::SetRespectGitignore)
                .size(18)
                .style(theme::matte_toggler_style)
                .into(),
        ),
        setting_row(
            "Exclude Patterns",
            "Comma-separated globs to skip (e.g. target/, node_modules/, *.tmp)",
            text_input("e.g. target/, node_modules/, *.tmp", &s.exclude_patterns)
                .on_input(Message::SetExcludePatterns)
                .padding([6, 10])
                .size(12)
                .width(Length::Fixed(300.0))
                .style(theme::dark_input_style)
                .into(),
        ),
        Space::with_height(8),
        text("Packboy v0.1.0  |  PHAE v2 (FastCDC + CM-Singularity + Argon2id/AEAD + BLAKE3 + Reed-Solomon ECC)")
            .size(11)
            .color(theme::TEXT_MUTED),
    ]
    .spacing(12)
    .padding([18, 24])
    .width(Length::Fill);

    let footer = container(
        row![
            Space::with_width(Length::Fill),
            button(text("Reset Defaults").size(13).align_x(Alignment::Center))
                .padding([9, 18])
                .style(theme::secondary_button)
                .on_press(Message::ResetSettings),
            button(text("Done").size(13).align_x(Alignment::Center))
                .padding([9, 26])
                .width(Length::Fixed(130.0))
                .style(theme::primary_button)
                .on_press(Message::ToggleSettings),
            Space::with_width(Length::Fill),
        ]
        .spacing(12),
    )
    .padding([14, 20])
    .width(Length::Fill)
    .style(theme::section_tint_style);

    column![
        scrollable(settings_body).height(Length::Fill),
        horizontal_rule(1).style(theme::divider_style),
        footer,
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn setting_row<'a>(
    title: &'a str,
    subtitle: &'a str,
    control: Element<'a, Message>,
) -> Element<'a, Message> {
    container(
        row![
            column![
                text(title).size(13).color(theme::TEXT_PRIMARY),
                text(subtitle).size(11).color(theme::TEXT_MUTED),
            ]
            .spacing(2)
            .width(Length::Fill),
            control,
        ]
        .spacing(16)
        .align_y(Alignment::Center),
    )
    .padding([11, 14])
    .width(Length::Fill)
    .style(theme::elevated_row_style)
    .into()
}
