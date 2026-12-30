use crate::app::{Message, Tab};
use crate::{logo, theme};
use iced::widget::{button, column, container, horizontal_rule, row, text, Space};
use iced::{Alignment, Element, Length};

pub fn view<'a>(active_tab: Tab, is_busy: bool, show_gear: bool) -> Element<'a, Message> {
    let brand = row![
        logo::header_icon(26.0),
        text("Packboy").size(15).color(theme::TEXT_PRIMARY),
    ]
    .spacing(10)
    .align_y(Alignment::Center)
    .width(Length::Fixed(130.0));

    let tabs = row![
        tab_btn("Compress", Tab::Compress, active_tab, is_busy),
        tab_btn("Extract", Tab::Extract, active_tab, is_busy),
        tab_btn("Verify", Tab::Verify, active_tab, is_busy),
    ]
    .spacing(4)
    .align_y(Alignment::Center);

    let right_slot: Element<'a, Message> = if show_gear && !is_busy {
        let gear_btn = button(logo::gear(17.0))
            .padding([6, 8])
            .style(theme::nav_tab_button(active_tab == Tab::Settings))
            .on_press(Message::ToggleSettings);

        container(gear_btn)
            .width(Length::Fixed(130.0))
            .align_x(iced::alignment::Horizontal::Right)
            .into()
    } else {
        Space::with_width(Length::Fixed(130.0)).into()
    };

    column![
        container(
            row![
                brand,
                Space::with_width(Length::Fill),
                tabs,
                Space::with_width(Length::Fill),
                right_slot,
            ]
            .align_y(Alignment::Center)
            .padding([10, 20]),
        )
        .width(Length::Fill)
        .style(theme::header_bar_style),
        horizontal_rule(1).style(theme::divider_style),
    ]
    .width(Length::Fill)
    .into()
}

fn tab_btn<'a>(label: &'a str, tab: Tab, active: Tab, disabled: bool) -> Element<'a, Message> {
    let mut b = button(text(label).size(13))
        .padding([6, 16])
        .style(theme::nav_tab_button(tab == active));
    if !disabled {
        b = b.on_press(Message::SwitchTab(tab));
    }
    b.into()
}
