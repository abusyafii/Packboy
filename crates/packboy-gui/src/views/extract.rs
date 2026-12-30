use crate::app::{Message, PackboyApp};
use crate::explorer::SelectionState;
use crate::views::compress::{error_strip, metric_tile};
use crate::{logo, theme};
use iced::widget::{
    button, checkbox, column, container, horizontal_rule, progress_bar, row, scrollable, text,
    text_input, Space,
};
use iced::{Alignment, Element, Length};
use packboy_core::format::spec::EntryKind;
use packboy_core::profile::OverwritePolicy;
use packboy_core::progress::format_bytes;

pub fn view<'a>(app: &'a PackboyApp) -> Element<'a, Message> {
    if app.extract_locked {
        return view_locked(app);
    }

    let Some(overview) = &app.inspected_archive else {
        let empty = container(
            column![
                logo::view(48.0),
                text("Drop an archive here to inspect or extract")
                    .size(15)
                    .color(theme::TEXT_PRIMARY),
                text("Instant archive preview and bit-exact extraction for .pboy, .tar.zst, .tar.gz, .tar.xz, .zip, and split .part001.")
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
            let ecc_label = if i.ecc_percent > 0 {
                format!("ECC {}%", i.ecc_percent)
            } else {
                "ECC Off".into()
            };
            if overview.encrypted {
                format!("Encrypted · {ecc_label}")
            } else {
                ecc_label
            }
        })
        .unwrap_or_else(|| "N/A".into());

    let mut list_col = column![].spacing(4);
    let mut selected_summary = format!("{} entries", overview.entries.len());
    let mut selected_count = overview.entries.len();
    let mut all_selected = true;

    if let Some(tree) = &app.extract_tree {
        let (rows, total_matching) = tree.visible_rows(&app.extract_filter);
        selected_count = tree.selected_file_count();
        all_selected = tree.is_all_selected();
        selected_summary = format!(
            "{} / {} files selected  |  {}",
            selected_count,
            tree.total_file_count(),
            format_bytes(tree.selected_bytes())
        );

        for row_item in rows {
            let indent = (row_item.depth as f32) * 18.0;
            let is_dir = row_item.kind == EntryKind::Directory;
            let checked = row_item.selection == SelectionState::Checked;
            let partial = row_item.selection == SelectionState::Partial;
            let node_idx = row_item.node_idx;

            let caret_el: Element<'a, Message> = if is_dir {
                let caret = if row_item.is_expanded { "v" } else { ">" };
                button(text(caret).size(11).color(theme::TEXT_SECONDARY))
                    .padding([1, 6])
                    .width(Length::Fixed(22.0))
                    .style(theme::ghost_button)
                    .on_press(Message::ToggleTreeExpand(row_item.full_path.clone()))
                    .into()
            } else {
                Space::with_width(22.0).into()
            };

            let kind_tag = match row_item.kind {
                EntryKind::Directory => "DIR",
                EntryKind::File => "FILE",
                EntryKind::Symlink => "LINK",
            };

            let name_el: Element<'a, Message> = if is_dir {
                button(
                    text(row_item.name)
                        .size(12)
                        .color(theme::TEXT_PRIMARY),
                )
                .padding([0, 2])
                .width(Length::Fill)
                .style(theme::ghost_button)
                .on_press(Message::ToggleTreeExpand(row_item.full_path.clone()))
                .into()
            } else {
                text(row_item.name)
                    .size(12)
                    .color(theme::TEXT_PRIMARY)
                    .width(Length::Fill)
                    .into()
            };

            let right_meta = if is_dir {
                format!("{} files  |  {}", row_item.file_count, format_bytes(row_item.size))
            } else {
                format_bytes(row_item.size)
            };

            list_col = list_col.push(
                container(
                    row![
                        Space::with_width(indent),
                        caret_el,
                        checkbox("", checked)
                            .size(15)
                            .on_toggle(move |_| Message::ToggleTreeSelect(node_idx))
                            .style(theme::matte_checkbox_style(partial)),
                        container(text(kind_tag).size(9).color(theme::TEXT_MUTED))
                            .padding([1, 5])
                            .style(theme::tag_style),
                        name_el,
                        text(right_meta)
                            .size(11)
                            .color(theme::TEXT_SECONDARY),
                    ]
                    .spacing(7)
                    .align_y(Alignment::Center),
                )
                .padding([5, 10])
                .width(Length::Fill)
                .style(theme::elevated_row_style),
            );
        }

        if total_matching > tree.visible_limit {
            let remaining = total_matching - tree.visible_limit;
            list_col = list_col.push(
                container(
                    button(
                        text(format!("Show more (+200, {remaining} remaining)"))
                            .size(11)
                            .color(theme::TEXT_SECONDARY),
                    )
                    .padding([5, 14])
                    .style(theme::secondary_button)
                    .on_press(Message::TreeShowMore),
                )
                .width(Length::Fill)
                .center_x(Length::Fill)
                .padding([6, 0]),
            );
        }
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
                text(selected_summary)
                    .size(12)
                    .color(theme::TEXT_SECONDARY),
                Space::with_width(Length::Fill),
                button(text("All").size(11))
                    .padding([4, 9])
                    .style(theme::secondary_button)
                    .on_press(Message::TreeSelectAll),
                button(text("None").size(11))
                    .padding([4, 9])
                    .style(theme::secondary_button)
                    .on_press(Message::TreeSelectNone),
                button(text("Expand").size(11))
                    .padding([4, 9])
                    .style(theme::ghost_button)
                    .on_press(Message::TreeExpandAll),
                button(text("Collapse").size(11))
                    .padding([4, 9])
                    .style(theme::ghost_button)
                    .on_press(Message::TreeCollapseAll),
                text_input("Filter files...", &app.extract_filter)
                    .on_input(Message::ExtractFilterChanged)
                    .padding([5, 10])
                    .size(12)
                    .width(Length::Fixed(200.0))
                    .style(theme::dark_input_style),
            ]
            .spacing(6)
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

    let mut conflict_row = row![].spacing(2);
    for policy in OverwritePolicy::ALL {
        conflict_row = conflict_row.push(
            button(text(policy.label()).size(11))
                .padding([5, 9])
                .style(theme::segment_button(app.extract_overwrite == policy))
                .on_press(Message::SelectExtractOverwrite(policy)),
        );
    }

    let conflict_group = row![
        text("ON CONFLICT").size(10).color(theme::TEXT_MUTED),
        container(conflict_row)
            .padding(3)
            .style(theme::segmented_track_style),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let dest_strip = container(
        row![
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
            conflict_group,
        ]
        .spacing(14)
        .align_y(Alignment::Center),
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
        let can_extract = selected_count > 0 || overview.entries.is_empty();
        let btn_label = if !app.extract_filter.trim().is_empty() {
            "Extract Filtered".to_string()
        } else if all_selected {
            "Extract All".to_string()
        } else {
            format!("Extract Selected ({selected_count})")
        };
        let mut extract_btn = button(text(btn_label).size(14).align_x(Alignment::Center))
            .padding([10, 24])
            .width(Length::Fixed(200.0))
            .style(theme::primary_button);
        if can_extract {
            extract_btn = extract_btn.on_press(Message::StartExtract);
        }
        row![
            Space::with_width(Length::Fill),
            extract_btn,
            Space::with_width(Length::Fill),
        ]
        .into()
    };

    let mut page = column![top_body].width(Length::Fill).height(Length::Fill);

    if let Some(done_msg) = &app.extract_done_message {
        let mut ok_row = row![
            text("OK:").size(12).color(theme::ACCENT_OK),
            text(done_msg)
                .size(12)
                .color(theme::TEXT_PRIMARY)
                .width(Length::Fill),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        if let Some(dest_dir) = &app.extract_done_dest {
            ok_row = ok_row.push(
                button(text("Open Folder").size(11))
                    .padding([4, 12])
                    .style(theme::secondary_button)
                    .on_press(Message::OpenFolder(dest_dir.clone())),
            );
        }

        page = page
            .push(horizontal_rule(1).style(theme::divider_style))
            .push(
                container(ok_row)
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

fn view_locked<'a>(app: &'a PackboyApp) -> Element<'a, Message> {
    let archive_name = app
        .extract_archive
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();

    let badge = if let Some(probe) = &app.extract_probe {
        if probe.ecc_enabled {
            format!(
                "Argon2id + XChaCha20-Poly1305  |  ECC {}% Self-Healing",
                probe.ecc_percent
            )
        } else {
            "Argon2id + XChaCha20-Poly1305 (filenames & metadata encrypted)".to_string()
        }
    } else {
        "Encrypted .pboy Archive".to_string()
    };

    let show_label = if app.show_extract_password {
        "Hide"
    } else {
        "Show"
    };

    let mut unlock_btn = button(
        text(if app.extract_unlocking {
            "Unlocking..."
        } else {
            "Unlock Archive"
        })
        .size(13)
        .align_x(Alignment::Center),
    )
    .padding([8, 20])
    .style(theme::primary_button);

    if !app.extract_password_input.is_empty() && !app.extract_unlocking {
        unlock_btn = unlock_btn.on_press(Message::UnlockExtractArchive);
    }

    let body = container(
        column![
            logo::view(48.0),
            text("Encrypted Archive").size(16).color(theme::TEXT_PRIMARY),
            text(archive_name).size(12).color(theme::TEXT_SECONDARY),
            text(badge).size(11).color(theme::TEXT_MUTED),
            Space::with_height(6),
            row![
                text_input("Enter password to unlock...", &app.extract_password_input)
                    .on_input(Message::ExtractPasswordChanged)
                    .on_submit(Message::UnlockExtractArchive)
                    .secure(!app.show_extract_password)
                    .padding([8, 12])
                    .size(13)
                    .width(Length::Fixed(280.0))
                    .style(theme::dark_input_style),
                button(text(show_label).size(12))
                    .padding([8, 12])
                    .style(theme::secondary_button)
                    .on_press(Message::ToggleShowExtractPassword),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            row![
                unlock_btn,
                button(text("Choose Another...").size(12))
                    .padding([8, 14])
                    .style(theme::secondary_button)
                    .on_press(Message::PickExtractArchive),
            ]
            .spacing(10)
            .padding([6, 0]),
        ]
        .spacing(8)
        .align_x(Alignment::Center),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .center_x(Length::Fill)
    .center_y(Length::Fill)
    .style(theme::drop_area_style(app.drag_hovered));

    let mut page = column![body].width(Length::Fill).height(Length::Fill);
    if let Some(err) = &app.error_message {
        page = page
            .push(horizontal_rule(1).style(theme::divider_style))
            .push(error_strip(err));
    }
    page.into()
}
