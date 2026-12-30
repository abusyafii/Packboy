use crate::app::{Message, PackboyApp};
use crate::views::compress::{error_strip, metric_tile};
use crate::{logo, theme};
use iced::widget::{
    button, column, container, horizontal_rule, progress_bar, row, scrollable, text, text_input,
    Space,
};
use iced::{Alignment, Element, Length};

pub fn view<'a>(app: &'a PackboyApp) -> Element<'a, Message> {
    let top_body: Element<'a, Message> = if let Some(report) = &app.integrity_report {
        let healthy = report.is_healthy();
        let accent = if healthy {
            theme::ACCENT_OK
        } else {
            theme::ACCENT_BLOOD_TEXT
        };

        let headline = if healthy
            && (report.repaired_superblocks > 0 || report.metadata_repaired > 0)
        {
            format!(
                "HEALED: Repaired {} superblock(s), {} metadata block(s) ({} shard(s))",
                report.repaired_superblocks, report.metadata_repaired, report.repaired_shards
            )
        } else if healthy {
            "HEALTHY: 100% BLAKE3 verified (header, blocks, footer & trailer intact)".to_string()
        } else {
            let meta_issues = usize::from(!report.header_valid)
                + usize::from(!report.footer_valid)
                + usize::from(!report.trailer_valid);
            format!(
                "CORRUPTED: {} damaged superblock(s), {} metadata issue(s) detected",
                report.corrupted_superblocks, meta_issues
            )
        };

        let archive_label = app
            .verify_archive
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();

        let mut log_col = column![].spacing(4);
        for line in &report.details {
            log_col = log_col.push(text(format!("- {line}")).size(12).color(theme::TEXT_SECONDARY));
        }

        container(
            column![
                row![
                    text(archive_label)
                        .size(12)
                        .color(theme::TEXT_SECONDARY)
                        .width(Length::Fill),
                    button(text("Change .pboy...").size(12))
                        .padding([5, 12])
                        .style(theme::secondary_button)
                        .on_press(Message::PickVerifyArchive),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                text(headline).size(15).color(accent),
                row![
                    metric_tile(
                        "Healthy",
                        format!("{}/{}", report.healthy_superblocks, report.total_superblocks),
                        theme::ACCENT_OK
                    ),
                    metric_tile(
                        "Corrupted",
                        report.corrupted_superblocks.to_string(),
                        if report.corrupted_superblocks == 0 {
                            theme::TEXT_SECONDARY
                        } else {
                            theme::ACCENT_BLOOD_TEXT
                        }
                    ),
                    metric_tile(
                        "Shards Healed",
                        report.repaired_shards.to_string(),
                        theme::ACCENT_TITANIUM
                    ),
                    metric_tile(
                        "Protection",
                        match (report.encrypted, report.ecc_enabled) {
                            (true, true) => "Encrypted · ECC ON".into(),
                            (true, false) => "Encrypted · ECC Off".into(),
                            (false, true) => "ECC Enabled".into(),
                            (false, false) => "BLAKE3 Only".into(),
                        },
                        theme::TEXT_SECONDARY
                    ),
                ]
                .spacing(8),
                scrollable(log_col).height(Length::Fill),
            ]
            .spacing(12)
            .height(Length::Fill),
        )
        .padding([16, 20])
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    } else if app.active_job.is_some() {
        let snap_col = if let Some(snap) = &app.live_progress {
            column![
                text(snap.stage.label()).size(15).color(theme::TEXT_PRIMARY),
                text(&snap.current_item)
                    .size(12)
                    .color(theme::TEXT_SECONDARY),
                progress_bar(0.0..=1.0, snap.fraction())
                    .height(7)
                    .style(theme::progress_style),
            ]
            .spacing(10)
        } else {
            column![text("Scanning...").size(14).color(theme::TEXT_SECONDARY)]
        };

        container(snap_col)
            .padding(24)
            .width(Length::Fill)
            .height(Length::Fill)
            .center_y(Length::Fill)
            .into()
    } else {
        let label = app
            .verify_archive
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "Drop a .pboy archive here to verify or repair".into());

        container(
            column![
                logo::view(48.0),
                text(label).size(14).color(theme::TEXT_PRIMARY),
                text("Cryptographic BLAKE3 integrity audit and Reed-Solomon self-healing.")
                    .size(12)
                    .color(theme::TEXT_MUTED),
                button(text("Select .pboy...").size(12))
                    .padding([8, 18])
                    .style(theme::secondary_button)
                    .on_press(Message::PickVerifyArchive),
            ]
            .spacing(10)
            .align_x(Alignment::Center),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .center_x(Length::Fill)
        .center_y(Length::Fill)
        .style(theme::drop_area_style(app.drag_hovered))
        .into()
    };

    let mut verify_btn = button(text("Verify").size(14).align_x(Alignment::Center))
        .padding([10, 24])
        .width(Length::Fixed(150.0))
        .style(theme::primary_button);
    let mut repair_btn = button(text("Repair (ECC)").size(14).align_x(Alignment::Center))
        .padding([10, 20])
        .width(Length::Fixed(150.0))
        .style(theme::secondary_button);

    if app.can_start_verify() {
        verify_btn = verify_btn.on_press(Message::StartVerify);
        repair_btn = repair_btn.on_press(Message::StartRepair);
    }

    let mut page = column![top_body].width(Length::Fill).height(Length::Fill);

    if app.verify_is_encrypted() && app.active_job.is_none() {
        let show_label = if app.show_verify_password {
            "Hide"
        } else {
            "Show"
        };
        page = page
            .push(horizontal_rule(1).style(theme::divider_style))
            .push(
                container(
                    row![
                        text("PASSWORD").size(10).color(theme::TEXT_MUTED),
                        text_input(
                            "Enter password for encrypted .pboy archive...",
                            &app.verify_password_input
                        )
                        .on_input(Message::VerifyPasswordChanged)
                        .on_submit(Message::StartVerify)
                        .secure(!app.show_verify_password)
                        .padding([6, 10])
                        .size(12)
                        .width(Length::Fill)
                        .style(theme::dark_input_style),
                        button(text(show_label).size(11))
                            .padding([6, 12])
                            .style(theme::secondary_button)
                            .on_press(Message::ToggleShowVerifyPassword),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .padding([10, 20])
                .width(Length::Fill)
                .style(theme::workspace_style),
            );
    }

    if let Some(err) = &app.error_message {
        page = page
            .push(horizontal_rule(1).style(theme::divider_style))
            .push(error_strip(err));
    }

    page = page
        .push(horizontal_rule(1).style(theme::divider_style))
        .push(
            container(
                row![
                    Space::with_width(Length::Fill),
                    verify_btn,
                    repair_btn,
                    Space::with_width(Length::Fill),
                ]
                .spacing(12),
            )
            .padding([14, 20])
            .width(Length::Fill)
            .style(theme::section_tint_style),
        );

    page.into()
}
