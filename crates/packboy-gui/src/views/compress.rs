use crate::app::{Message, PackboyApp};
use crate::{logo, theme};
use iced::widget::{
    button, column, container, horizontal_rule, progress_bar, row, scrollable, text, text_input,
    toggler, tooltip, Space,
};
use iced::{Alignment, Element, Length, Padding};
use packboy_core::profile::{ArchiveFormat, Profile};
use packboy_core::progress::{format_bytes, format_duration_ms};

pub fn view<'a>(app: &'a PackboyApp) -> Element<'a, Message> {
    if let Some(progress) = &app.live_progress {
        if app.active_job.is_some() {
            return view_live_progress(progress);
        }
    }

    if let Some(summary) = &app.last_summary {
        return view_completed(summary);
    }

    // TOP FLEXIBLE SECTION: Fills all available vertical height cleanly!
    let top_area: Element<'a, Message> = if app.staged_items.is_empty() {
        let drop_title = if app.drag_hovered {
            "Release to add files or folders"
        } else {
            "Drop files or folders here"
        };

        container(
            column![
                logo::view(54.0),
                text(drop_title).size(15).color(theme::TEXT_PRIMARY),
                text("Shrink massive files to a fraction. Zero data lost.")
                    .size(12)
                    .color(theme::TEXT_MUTED),
                row![
                    button(text("+ Add Files").size(12))
                        .padding([8, 16])
                        .style(theme::secondary_button)
                        .on_press(Message::PickFiles),
                    button(text("+ Add Folder").size(12))
                        .padding([8, 16])
                        .style(theme::secondary_button)
                        .on_press(Message::PickFolder),
                ]
                .spacing(10)
                .padding([6, 0]),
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
    } else {
        let total_size: u64 = app.staged_items.iter().map(|i| i.size).sum();

        let toolbar = row![
            text(format!(
                "{} item{}  |  {}",
                app.staged_items.len(),
                if app.staged_items.len() == 1 { "" } else { "s" },
                format_bytes(total_size)
            ))
            .size(12)
            .color(theme::TEXT_SECONDARY),
            Space::with_width(Length::Fill),
            button(text("+ Files").size(12))
                .padding([5, 11])
                .style(theme::secondary_button)
                .on_press(Message::PickFiles),
            button(text("+ Folder").size(12))
                .padding([5, 11])
                .style(theme::secondary_button)
                .on_press(Message::PickFolder),
            button(text("Clear").size(12))
                .padding([5, 10])
                .style(theme::ghost_button)
                .on_press(Message::ClearStaged),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let mut list_col = column![].spacing(6);
        for (idx, item) in app.staged_items.iter().enumerate() {
            let tag = if item.is_dir { "DIR" } else { "FILE" };
            list_col = list_col.push(
                container(
                    row![
                        container(text(tag).size(10).color(theme::TEXT_SECONDARY))
                            .padding([2, 6])
                            .style(theme::tag_style),
                        text(&item.name)
                            .size(13)
                            .color(theme::TEXT_PRIMARY)
                            .width(Length::Fill),
                        text(format_bytes(item.size))
                            .size(12)
                            .color(theme::TEXT_SECONDARY),
                        button(text("x").size(13))
                            .padding([2, 8])
                            .style(theme::ghost_button)
                            .on_press(Message::RemoveStaged(idx)),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .padding([8, 12])
                .width(Length::Fill)
                .style(theme::elevated_row_style),
            );
        }

        container(
            column![
                toolbar,
                scrollable(list_col).height(Length::Fill),
            ]
            .spacing(10)
            .height(Length::Fill),
        )
        .padding([16, 20])
        .width(Length::Fill)
        .height(Length::Fill)
        .style(theme::drop_area_style(app.drag_hovered))
        .into()
    };

    // UNIFIED BOTTOM PANEL: Estimate + Options + Centered Proportional "Compress" Button
    let mut bottom = column![].width(Length::Fill);

    if !app.staged_items.is_empty() {
        bottom = bottom
            .push(horizontal_rule(1).style(theme::divider_style))
            .push(view_estimate_strip(app));
    }

    if let Some(err) = &app.error_message {
        bottom = bottom
            .push(horizontal_rule(1).style(theme::divider_style))
            .push(error_strip(err));
    }

    // Single unified row: PROFILE | FORMAT | INTEGRITY | OUTPUT
    let mut profile_row = row![].spacing(2);
    for p in Profile::ALL {
        let btn = button(text(p.name()).size(11))
            .padding([6, 8])
            .style(theme::segment_button(app.profile == p))
            .on_press(Message::SelectProfile(p));
        profile_row = profile_row.push(styled_tooltip(btn, profile_tooltip(p)));
    }
    let profile_group = column![
        text("PROFILE").size(10).color(theme::TEXT_MUTED),
        container(profile_row)
            .padding(3)
            .height(Length::Fixed(34.0))
            .center_y(Length::Fixed(34.0))
            .style(theme::segmented_track_style),
    ]
    .spacing(6);

    let mut format_row = row![].spacing(2);
    for f in ArchiveFormat::ALL {
        let btn = button(text(format!(".{}", f.extension())).size(11))
            .padding([6, 8])
            .style(theme::segment_button(app.format == f))
            .on_press(Message::SelectFormat(f));
        format_row = format_row.push(styled_tooltip(btn, format_tooltip(f)));
    }
    let format_group = column![
        text("FORMAT").size(10).color(theme::TEXT_MUTED),
        container(format_row)
            .padding(3)
            .height(Length::Fixed(34.0))
            .center_y(Length::Fixed(34.0))
            .style(theme::segmented_track_style),
    ]
    .spacing(6);

    let out_display = app
        .output_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "Auto ( same folder as input )".to_string());

    let output_group = column![
        text("OUTPUT").size(10).color(theme::TEXT_MUTED),
        container(
            row![
                text(out_display)
                    .size(12)
                    .color(theme::TEXT_SECONDARY)
                    .width(Length::Fill),
                button(text("Browse").size(11))
                    .padding([4, 10])
                    .style(theme::secondary_button)
                    .on_press(Message::PickOutputPath),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        )
        .padding(Padding {
            top: 3.0,
            right: 5.0,
            bottom: 3.0,
            left: 12.0,
        })
        .height(Length::Fixed(34.0))
        .center_y(Length::Fixed(34.0))
        .width(Length::Fill)
        .style(theme::path_bar_style),
    ]
    .spacing(6)
    .width(Length::Fill);

    let mut single_row = row![profile_group, format_group]
        .spacing(12)
        .align_y(Alignment::End);

    if app.format == ArchiveFormat::Pboy {
        let encrypt_toggle = styled_tooltip(
            toggler(app.encrypt_enabled)
                .label("Encrypt")
                .on_toggle(Message::ToggleEncrypt)
                .size(15)
                .text_size(12)
                .style(theme::matte_toggler_style),
            "Encrypt — Argon2id + XChaCha20-Poly1305\nPassword-protects archive data, filenames, folder tree, and metadata.",
        );
        let ecc_pct = app.settings.ecc_percent;
        let ecc_toggle = styled_tooltip(
            toggler(app.ecc_enabled)
                .label(format!("ECC {ecc_pct}%"))
                .on_toggle(Message::ToggleEcc)
                .size(15)
                .text_size(12)
                .style(theme::matte_toggler_style),
            format!(
                "Reed-Solomon ECC ({ecc_pct}% parity)\nAdds self-healing parity so bit-rot or damaged blocks can be repaired in-place."
            ),
        );
        let blake3_tip = if app.profile == Profile::Extreme {
            "BLAKE3 Deep Verify (auto on Extreme)\nVerifies hashes AND full in-memory decode + raw BLAKE3 after writing."
        } else {
            "BLAKE3 Post-Write Verify\nReads back the archive after writing to confirm 100% cryptographic integrity."
        };
        let blake3_toggle = styled_tooltip(
            toggler(app.verify_after_write)
                .label("BLAKE3")
                .on_toggle(Message::ToggleVerifyAfter)
                .size(15)
                .text_size(12)
                .style(theme::matte_toggler_style),
            blake3_tip,
        );

        let integrity_controls = container(
            row![
                encrypt_toggle,
                Space::with_width(10),
                ecc_toggle,
                Space::with_width(10),
                blake3_toggle,
            ]
            .align_y(Alignment::Center),
        )
        .padding([0, 10])
        .height(Length::Fixed(34.0))
        .center_y(Length::Fixed(34.0))
        .style(theme::segmented_track_style);

        let integrity_group = column![
            text("SECURITY & INTEGRITY").size(10).color(theme::TEXT_MUTED),
            integrity_controls,
        ]
        .spacing(6);

        single_row = single_row.push(integrity_group);
    }

    single_row = single_row.push(output_group);

    let controls_inner = container(single_row).width(Length::Fill);

    // Centered, proportional "Compress" button
    let mut cta = button(
        text("Compress")
            .size(14)
            .align_x(Alignment::Center),
    )
    .padding([10, 28])
    .width(Length::Fixed(180.0))
    .style(theme::primary_button);

    if app.can_start_compress() {
        cta = cta.on_press(Message::StartCompress);
    }

    let action_footer = container(
        row![
            Space::with_width(Length::Fill),
            cta,
            Space::with_width(Length::Fill),
        ]
        .align_y(Alignment::Center),
    )
    .padding([14, 20])
    .width(Length::Fill)
    .style(theme::section_tint_style);

    bottom = bottom
        .push(horizontal_rule(1).style(theme::divider_style))
        .push(
            container(controls_inner)
                .padding([14, 20])
                .width(Length::Fill)
                .style(theme::workspace_style),
        );

    if app.encrypt_enabled && app.format == ArchiveFormat::Pboy {
        bottom = bottom
            .push(horizontal_rule(1).style(theme::divider_style))
            .push(view_password_strip(app));
    }

    bottom = bottom
        .push(horizontal_rule(1).style(theme::divider_style))
        .push(action_footer);

    column![top_area, bottom]
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

fn view_estimate_strip<'a>(app: &'a PackboyApp) -> Element<'a, Message> {
    if app.estimating {
        return container(
            row![
                text("Estimating output size and time...")
                    .size(12)
                    .color(theme::TEXT_MUTED),
            ]
            .align_y(Alignment::Center),
        )
        .padding([10, 20])
        .width(Length::Fill)
        .style(theme::section_tint_style)
        .into();
    }

    if let Some(est) = &app.size_estimate {
        let prefix = if est.is_exact { "" } else { "~" };
        let saved = est.saved_percent();
        let saved_str = if saved >= 0.0 {
            format!("-{saved:.1}% ({:.2}x)", est.ratio())
        } else {
            "Store (incompressible)".to_string()
        };
        let time_str = format_duration_ms(est.estimated_duration_ms);

        return container(
            row![
                text("ESTIMATED SIZE").size(10).color(theme::TEXT_MUTED),
                text(format!(
                    "{} -> {}{}",
                    format_bytes(est.original_bytes),
                    prefix,
                    format_bytes(est.estimated_bytes)
                ))
                .size(13)
                .color(theme::TEXT_PRIMARY),
                text(saved_str).size(12).color(theme::ACCENT_BLOOD_TEXT),
                Space::with_width(Length::Fill),
                text("EST. TIME").size(10).color(theme::TEXT_MUTED),
                text(time_str).size(13).color(theme::ACCENT_TITANIUM),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        )
        .padding([10, 20])
        .width(Length::Fill)
        .style(theme::section_tint_style)
        .into();
    }

    Space::with_height(0).into()
}

fn view_password_strip<'a>(app: &'a PackboyApp) -> Element<'a, Message> {
    let status_el: Element<'a, Message> = if app.compress_password.is_empty() {
        text("Enter password (Argon2id + XChaCha20-Poly1305)")
            .size(11)
            .color(theme::TEXT_MUTED)
            .into()
    } else if app.compress_password != app.compress_password_confirm {
        text("Passwords do not match")
            .size(11)
            .color(theme::ACCENT_BLOOD_TEXT)
            .into()
    } else {
        text("Ready (filenames & metadata encrypted)")
            .size(11)
            .color(theme::ACCENT_OK)
            .into()
    };

    let show_label = if app.show_compress_password {
        "Hide"
    } else {
        "Show"
    };

    container(
        row![
            text("PASSWORD").size(10).color(theme::TEXT_MUTED),
            text_input("Password...", &app.compress_password)
                .on_input(Message::CompressPasswordChanged)
                .secure(!app.show_compress_password)
                .padding([5, 10])
                .size(12)
                .width(Length::Fixed(200.0))
                .style(theme::dark_input_style),
            text_input("Confirm password...", &app.compress_password_confirm)
                .on_input(Message::CompressPasswordConfirmChanged)
                .secure(!app.show_compress_password)
                .padding([5, 10])
                .size(12)
                .width(Length::Fixed(200.0))
                .style(theme::dark_input_style),
            button(text(show_label).size(11))
                .padding([5, 10])
                .style(theme::secondary_button)
                .on_press(Message::ToggleShowCompressPassword),
            Space::with_width(Length::Fill),
            status_el,
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .padding([10, 20])
    .width(Length::Fill)
    .style(theme::section_tint_style)
    .into()
}

fn view_live_progress<'a>(snap: &'a packboy_core::progress::ProgressSnapshot) -> Element<'a, Message> {
    let pct = snap.fraction() * 100.0;
    let speed = if snap.throughput_bps > 0.0 {
        format!("{}/s", format_bytes(snap.throughput_bps as u64))
    } else {
        "...".into()
    };

    let eta = if snap.throughput_bps > 1.0 && snap.bytes_total > snap.bytes_processed {
        let rem = (snap.bytes_total - snap.bytes_processed) as f64 / snap.throughput_bps;
        format_duration_ms((rem * 1000.0) as u64)
    } else {
        "< 1s".into()
    };

    let main_area = container(
        column![
            row![
                column![
                    text(snap.stage.label())
                        .size(16)
                        .color(theme::TEXT_PRIMARY),
                    text(&snap.current_item)
                        .size(12)
                        .color(theme::TEXT_SECONDARY),
                ]
                .spacing(4),
                Space::with_width(Length::Fill),
                text(format!("{pct:.1}%"))
                    .size(22)
                    .color(theme::TEXT_PRIMARY),
            ]
            .align_y(Alignment::Center),
            progress_bar(0.0..=1.0, snap.fraction())
                .height(8)
                .style(theme::progress_style),
            row![
                text(format!(
                    "{} / {}",
                    format_bytes(snap.bytes_processed),
                    format_bytes(snap.bytes_total)
                ))
                .size(12)
                .color(theme::TEXT_SECONDARY),
                Space::with_width(Length::Fill),
                text(format!(
                    "Elapsed {:.1}s  |  ETA {}",
                    snap.elapsed_ms as f64 / 1000.0,
                    eta
                ))
                .size(12)
                .color(theme::TEXT_MUTED),
            ],
            Space::with_height(10),
            row![
                metric_tile("Speed", speed, theme::TEXT_PRIMARY),
                metric_tile(
                    "Dedup Saved",
                    format_bytes(snap.dedup_saved_bytes),
                    theme::ACCENT_TITANIUM
                ),
                metric_tile("Engine", snap.active_engine.clone(), theme::ACCENT_TITANIUM),
                metric_tile(
                    "Written",
                    format_bytes(snap.bytes_written),
                    theme::TEXT_PRIMARY
                ),
            ]
            .spacing(10),
        ]
        .spacing(12),
    )
    .padding(24)
    .width(Length::Fill)
    .height(Length::Fill)
    .center_y(Length::Fill);

    let footer = container(
        row![
            Space::with_width(Length::Fill),
            button(text("Cancel").size(13).align_x(Alignment::Center))
                .padding([9, 24])
                .width(Length::Fixed(140.0))
                .style(theme::danger_button)
                .on_press(Message::CancelJob),
            Space::with_width(Length::Fill),
        ],
    )
    .padding([14, 20])
    .width(Length::Fill)
    .style(theme::section_tint_style);

    column![
        main_area,
        horizontal_rule(1).style(theme::divider_style),
        footer,
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn view_completed<'a>(
    summary: &'a packboy_core::format::spec::CompressionSummary,
) -> Element<'a, Message> {
    let engines = if summary.codec_usage.is_empty() {
        "Standard".to_string()
    } else {
        summary
            .codec_usage
            .keys()
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    };

    let body = container(
        column![
            row![
                text("Compression Complete")
                    .size(16)
                    .color(theme::ACCENT_OK),
                Space::with_width(Length::Fill),
                text(format!("{:.2}s", summary.elapsed_ms as f64 / 1000.0))
                    .size(12)
                    .color(theme::TEXT_MUTED),
            ],
            row![
                text(format_bytes(summary.original_bytes))
                    .size(20)
                    .color(theme::TEXT_SECONDARY),
                text("  ->  ").size(20).color(theme::TEXT_MUTED),
                text(format_bytes(summary.compressed_bytes))
                    .size(24)
                    .color(theme::TEXT_PRIMARY),
                Space::with_width(Length::Fill),
                text(format!(
                    "-{:.1}%  ({:.2}x)",
                    summary.saved_percent(),
                    summary.ratio()
                ))
                .size(14)
                .color(theme::ACCENT_BLOOD_TEXT),
            ]
            .align_y(Alignment::Center),
            text(summary.output_path.display().to_string())
                .size(12)
                .color(theme::TEXT_MUTED),
            Space::with_height(8),
            row![
                metric_tile("Files", summary.file_count.to_string(), theme::TEXT_PRIMARY),
                metric_tile(
                    "Dedup Saved",
                    format_bytes(summary.dedup_saved_bytes),
                    theme::ACCENT_TITANIUM
                ),
                metric_tile("Engines", engines, theme::TEXT_PRIMARY),
                metric_tile(
                    "Security / Integrity",
                    match (summary.encrypted, summary.verified) {
                        (true, true) => "Encrypted · BLAKE3 OK".to_string(),
                        (true, false) => "Encrypted (AEAD)".to_string(),
                        (false, true) => "BLAKE3 OK".to_string(),
                        (false, false) => "Skipped".to_string(),
                    },
                    theme::ACCENT_OK
                ),
            ]
            .spacing(10),
        ]
        .spacing(12),
    )
    .padding(24)
    .width(Length::Fill)
    .height(Length::Fill)
    .center_y(Length::Fill);

    let footer = container(
        row![
            Space::with_width(Length::Fill),
            button(text("Open Folder").size(13))
                .padding([9, 18])
                .style(theme::secondary_button)
                .on_press(Message::OpenFolder(summary.output_path.clone())),
            button(text("Inspect Archive").size(13))
                .padding([9, 18])
                .style(theme::secondary_button)
                .on_press(Message::InspectPath(summary.output_path.clone())),
            button(text("Compress More").size(13))
                .padding([9, 22])
                .style(theme::primary_button)
                .on_press(Message::ResetCompressView),
            Space::with_width(Length::Fill),
        ]
        .spacing(12),
    )
    .padding([14, 20])
    .width(Length::Fill)
    .style(theme::section_tint_style);

    column![
        body,
        horizontal_rule(1).style(theme::divider_style),
        footer,
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

pub fn metric_tile<'a>(label: &'a str, value: String, color: iced::Color) -> Element<'a, Message> {
    container(
        column![
            text(label).size(11).color(theme::TEXT_MUTED),
            text(value).size(14).color(color),
        ]
        .spacing(4),
    )
    .padding(12)
    .width(Length::Fill)
    .style(theme::elevated_row_style)
    .into()
}

pub fn error_strip<'a>(msg: &'a str) -> Element<'a, Message> {
    container(
        row![
            text("Error:").size(12).color(theme::ACCENT_BLOOD_TEXT),
            text(msg).size(12).color(theme::TEXT_PRIMARY),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    )
    .padding([10, 20])
    .width(Length::Fill)
    .style(theme::section_tint_style)
    .into()
}

fn styled_tooltip<'a>(
    content: impl Into<Element<'a, Message>>,
    tip: impl Into<String>,
) -> Element<'a, Message> {
    tooltip(
        content,
        container(text(tip.into()).size(11).color(theme::TEXT_PRIMARY))
            .padding([6, 10])
            .style(theme::tooltip_style),
        tooltip::Position::Top,
    )
    .gap(6)
    .into()
}

pub fn profile_tooltip(p: Profile) -> &'static str {
    match p {
        Profile::Fast => {
            "Fast — Maximum speed\nStreaming Zstd-3 + FastCDC dedup. Best for rapid transfers & daily backups."
        }
        Profile::Balanced => {
            "Balanced — Everyday default\nAdaptive Zstd-15 / Brotli-6 + binary & numeric filters. Great speed & ratio."
        }
        Profile::High => {
            "High — Strong compression\nSolid LZMA2 & Brotli-11 + Columnar CSV & Deflate precomp. Ideal for storage."
        }
        Profile::Ultra => {
            "Ultra — Multi-engine race\nRaces LZMA2, Brotli-11, Zstd-19 & CM-Singularity per block for high density."
        }
        Profile::Extreme => {
            "Extreme — Maximum shrinkage\n16 MiB blocks + Columnar/LZP + BWT-Range + LZMA2-64M + 14-model Singularity-X\nwith automatic deep decode verification (slowest, smallest output)."
        }
    }
}

pub fn format_tooltip(f: ArchiveFormat) -> &'static str {
    match f {
        ArchiveFormat::Pboy => {
            ".pboy — Packboy Native (Recommended)\nSupports global dedup, Extreme/Ultra engines, seekable extract, encryption & ECC."
        }
        ArchiveFormat::TarZst => {
            ".tar.zst — Zstandard Tarball\nFast, widely supported modern Linux format. No encryption or ECC."
        }
        ArchiveFormat::TarGz => {
            ".tar.gz — Gzip Tarball\nClassic universal Unix/Linux compatibility everywhere. Lower ratio."
        }
        ArchiveFormat::TarXz => {
            ".tar.xz — XZ / LZMA2 Tarball\nHigh-ratio standard Linux archive. Slower, single-stream."
        }
        ArchiveFormat::Zip => {
            ".zip — Universal ZIP\nOpens natively on Windows, macOS & Linux without extra software."
        }
    }
}
