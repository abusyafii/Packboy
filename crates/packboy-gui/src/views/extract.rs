use crate::app::{Message, PackboyApp};
use crate::views::compress::{error_strip, metric_tile};
use crate::{logo, theme};
use iced::widget::{
    button, column, container, horizontal_rule, progress_bar, row, scrollable, text, text_input,
    Space,
};
use iced::{Alignment, Element, Length};
use packboy_core::format::spec::EntryKind;
use packboy_core::progress::format_bytes;

pub fn view<'a>(app: &'a PackboyApp) -> Element<'a, Message> {
    let Some(overview) = &app.inspected_archive else {
        let empty = container(
            column![
                logo::view(48.0),
                text("Drop an archive here to inspect or extract")
                    .size(15)
                    .color(theme::TEXT_PRIMARY),
                text("Instant archive preview and bit-exact extraction for .pboy, .tar.zst, and .zip.")
                    .size(12)
                    .color(theme::TEXT_MUTED),
                button(text("Open Archive...").size(12))
                    .padding([8, 18])
                    .style(theme::secondary_button)
                    .on_press(Message::PickExtractArchive),
            ]
            .spacing(10)
            .align_x(Alignment::Center),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .center_x(Length::Fill)
        .center_y(Length::Fill)
        .style(theme::drop_area_style(app.drag_hovered));

        let mut col = column![empty].width(Length::Fill).height(Length::Fill);
        if let Some(err) = &app.error_message {
            col = col
                .push(horizontal_rule(1).style(theme::divider_style))
                .push(error_strip(err));
        }
        return col.into();
    };

    let archive_name = app
        .extract_archive
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();

    let raw_total: u64 = overview
        .pboy_index
        .as_ref()
        .map(|i| i.stats.total_raw_bytes)
        .unwrap_or_else(|| overview.entries.iter().map(|e| e.size).sum());

    let saved_str = if raw_total > 0 {
        let pct = (1.0 - (overview.archive_bytes as f64 / raw_total as f64)) * 100.0;
        format!("-{pct:.1}%")
    } else {
        "0.0%".into()
    };

    let ecc_str = overview
        .pboy_index
        .as_ref()
        .map(|i| {
            if i.ecc_percent > 0 {
                format!("ECC {}%", i.ecc_percent)
            } else {
                "Off".into()
            }
        })
        .unwrap_or_else(|| "N/A".into());

    let filter_lower = app.extract_filter.to_ascii_lowercase();
    let filtered: Vec<_> = overview
        .entries
        .iter()
        .filter(|e| {
            filter_lower.is_empty() || e.path.to_ascii_lowercase().contains(&filter_lower)
        })
        .collect();

    let mut list_col = column![].spacing(4);
    for entry in filtered.iter().take(300) {
        let kind_tag = match entry.kind {
            EntryKind::Directory => "DIR",
            EntryKind::File => "FILE",
            EntryKind::Symlink => "LINK",
        };
        list_col = list_col.push(
            container(
                row![
                    text(kind_tag)
                        .size(10)
                        .color(theme::TEXT_MUTED)
                        .width(Length::Fixed(36.0)),
                    text(&entry.path)
                        .size(12)
                        .color(theme::TEXT_PRIMARY)
                        .width(Length::Fill),
                    text(format_bytes(entry.size))
                        .size(11)
                        .color(theme::TEXT_SECONDARY),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .padding([6, 10])
            .width(Length::Fill)
            .style(theme::elevated_row_style),
        );
    }

    let top_body = container(
        column![
            row![
                text(archive_name)
                    .size(12)
                    .color(theme::TEXT_SECONDARY)
                    .width(Length::Fill),
                button(text("Change Archive...").size(12))
                    .padding([5, 12])
                    .style(theme::secondary_button)
                    .on_press(Message::PickExtractArchive),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            row![
                metric_tile(
                    "Archive",
                    format_bytes(overview.archive_bytes),
                    theme::TEXT_PRIMARY
                ),
                metric_tile("Original", format_bytes(raw_total), theme::TEXT_SECONDARY),
                metric_tile("Saved", saved_str, theme::ACCENT_BLOOD_TEXT),
                metric_tile("Recovery", ecc_str, theme::ACCENT_TITANIUM),
            ]
            .spacing(8),
            row![
                text(format!(
                    "{} / {} entries",
                    filtered.len(),
                    overview.entries.len()
                ))
                .size(12)
                .color(theme::TEXT_SECONDARY),
                Space::with_width(Length::Fill),
                text_input("Filter files...", &app.extract_filter)
                    .on_input(Message::ExtractFilterChanged)
                    .padding([5, 10])
                    .size(12)
                    .width(Length::Fixed(220.0))
                    .style(theme::dark_input_style),
            ]
            .align_y(Alignment::Center),
            scrollable(list_col).height(Length::Fill),
        ]
        .spacing(10)
        .height(Length::Fill),
    )
    .padding([14, 20])
    .width(Length::Fill)
    .height(Length::Fill)
    .style(theme::drop_area_style(app.drag_hovered));

    let dest_label = app
        .extract_dest
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "Auto ( same folder as archive )".into());

    let dest_strip = container(
        container(
            row![
                text("DESTINATION").size(10).color(theme::TEXT_MUTED),
                text(dest_label)
                    .size(12)
                    .color(theme::TEXT_SECONDARY)
                    .width(Length::Fill),
                button(text("Browse...").size(12))
                    .padding([5, 12])
                    .style(theme::secondary_button)
                    .on_press(Message::PickExtractDest),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
        )
        .padding([6, 8])
        .width(Length::Fill)
        .style(theme::path_bar_style),
    )
    .padding([12, 20])
    .width(Length::Fill)
    .style(theme::workspace_style);

    let footer_content: Element<'a, Message> = if app.active_job.is_some() {
        if let Some(snap) = &app.live_progress {
            column![
                row![
                    text(&snap.current_item)
                        .size(12)
                        .color(theme::TEXT_PRIMARY),
                    Space::with_width(Length::Fill),
                    button(text("Cancel").size(11))
                        .padding([4, 10])
                        .style(theme::danger_button)
                        .on_press(Message::CancelJob),
                ]
                .align_y(Alignment::Center),
                progress_bar(0.0..=1.0, snap.fraction())
                    .height(7)
                    .style(theme::progress_style),
            ]
            .spacing(8)
            .into()
        } else {
            Space::with_height(0).into()
        }
    } else {
        let btn_label = if app.extract_filter.trim().is_empty() {
            "Extract"
        } else {
            "Extract Filtered"
        };
        row![
            Space::with_width(Length::Fill),
            button(text(btn_label).size(14).align_x(Alignment::Center))
                .padding([10, 28])
                .width(Length::Fixed(180.0))
                .style(theme::primary_button)
                .on_press(Message::StartExtract),
            Space::with_width(Length::Fill),
        ]
        .into()
    };

    let mut page = column![top_body].width(Length::Fill).height(Length::Fill);

    if let Some(done_msg) = &app.extract_done_message {
        page = page
            .push(horizontal_rule(1).style(theme::divider_style))
            .push(
                container(
                    row![
                        text("OK:").size(12).color(theme::ACCENT_OK),
                        text(done_msg).size(12).color(theme::TEXT_PRIMARY),
                    ]
                    .spacing(8),
                )
                .padding([10, 20])
                .width(Length::Fill)
                .style(theme::section_tint_style),
            );
    }

    if let Some(err) = &app.error_message {
        page = page
            .push(horizontal_rule(1).style(theme::divider_style))
            .push(error_strip(err));
    }

    page = page
        .push(horizontal_rule(1).style(theme::divider_style))
        .push(dest_strip)
        .push(horizontal_rule(1).style(theme::divider_style))
        .push(
            container(footer_content)
                .padding([14, 20])
                .width(Length::Fill)
                .style(theme::section_tint_style),
        );

    page.into()
}
