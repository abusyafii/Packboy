use iced::widget::{button, checkbox, container, progress_bar, rule, text_input, toggler};
use iced::{Border, Color, Shadow, Theme};

// Matte Graphene Dark + Deep Blood Red Palette (Zero Neon / Zero Glow)
pub const BG_CANVAS: Color = Color::from_rgb(0.055, 0.059, 0.071); // #0E0F12 Matte Carbon
pub const BG_SURFACE: Color = Color::from_rgb(0.075, 0.082, 0.100); // #13151A Unified Workspace
pub const BG_ELEVATED: Color = Color::from_rgb(0.106, 0.114, 0.137); // #1B1D23 Brushed Graphite
pub const BG_HOVER: Color = Color::from_rgb(0.137, 0.149, 0.180); // #23262E
pub const BORDER_SUBTLE: Color = Color::from_rgb(0.141, 0.153, 0.184); // #24272F Hairline
pub const BORDER_STRONG: Color = Color::from_rgb(0.212, 0.227, 0.271); // #363A45

// Calm Matte Deep Blood Red (Oxblood — zero bright neon glare)
pub const ACCENT_BLOOD: Color = Color::from_rgb(0.561, 0.114, 0.114); // #8F1D1D
pub const ACCENT_BLOOD_HOVER: Color = Color::from_rgb(0.643, 0.141, 0.141); // #A42424
pub const ACCENT_BLOOD_PRESSED: Color = Color::from_rgb(0.455, 0.086, 0.086); // #741616
pub const ACCENT_BLOOD_TEXT: Color = Color::from_rgb(0.761, 0.255, 0.255); // #C24141

pub const ACCENT_TITANIUM: Color = Color::from_rgb(0.812, 0.827, 0.855); // #CFD3DA
pub const ACCENT_OK: Color = Color::from_rgb(0.286, 0.620, 0.412); // #499E69 Muted Sage-Green

pub const TEXT_PRIMARY: Color = Color::from_rgb(0.922, 0.929, 0.941); // #EBEDF0
pub const TEXT_SECONDARY: Color = Color::from_rgb(0.588, 0.612, 0.659); // #969CA8
pub const TEXT_MUTED: Color = Color::from_rgb(0.400, 0.424, 0.471); // #666C78

pub fn graphene_theme() -> Theme {
    Theme::custom(
        "Graphene Matte".to_string(),
        iced::theme::Palette {
            background: BG_SURFACE,
            text: TEXT_PRIMARY,
            primary: ACCENT_BLOOD,
            success: ACCENT_OK,
            danger: ACCENT_BLOOD_TEXT,
        },
    )
}

pub fn header_bar_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(BG_CANVAS.into()),
        border: Border {
            color: BORDER_SUBTLE,
            width: 0.0,
            radius: 0.0.into(),
        },
        ..Default::default()
    }
}

pub fn workspace_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(BG_SURFACE.into()),
        ..Default::default()
    }
}

pub fn section_tint_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(BG_CANVAS.into()),
        ..Default::default()
    }
}

pub fn elevated_row_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(BG_ELEVATED.into()),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 6.0.into(),
        },
        ..Default::default()
    }
}

pub fn drop_area_style(hovered: bool) -> impl Fn(&Theme) -> container::Style {
    move |_theme| container::Style {
        background: Some(if hovered { BG_ELEVATED } else { BG_SURFACE }.into()),
        border: Border {
            color: if hovered { BORDER_STRONG } else { Color::TRANSPARENT },
            width: if hovered { 1.5 } else { 0.0 },
            radius: 0.0.into(),
        },
        ..Default::default()
    }
}

pub fn tag_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(BG_HOVER.into()),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 4.0.into(),
        },
        ..Default::default()
    }
}

pub fn tooltip_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(BG_CANVAS.into()),
        text_color: Some(TEXT_PRIMARY),
        border: Border {
            color: BORDER_STRONG,
            width: 1.0,
            radius: 6.0.into(),
        },
        shadow: Shadow {
            color: Color::from_rgba(0.0, 0.0, 0.0, 0.45),
            offset: iced::Vector::new(0.0, 3.0),
            blur_radius: 10.0,
        },
    }
}

pub fn divider_style(_theme: &Theme) -> rule::Style {
    rule::Style {
        color: BORDER_SUBTLE,
        width: 1,
        radius: 0.0.into(),
        fill_mode: rule::FillMode::Full,
    }
}

pub fn primary_button(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => ACCENT_BLOOD_HOVER,
        button::Status::Pressed => ACCENT_BLOOD_PRESSED,
        button::Status::Disabled => BG_ELEVATED,
        button::Status::Active => ACCENT_BLOOD,
    };
    let text_color = match status {
        button::Status::Disabled => TEXT_MUTED,
        _ => TEXT_PRIMARY,
    };
    button::Style {
        background: Some(bg.into()),
        text_color,
        border: Border {
            radius: 7.0.into(),
            width: 1.0,
            color: match status {
                button::Status::Disabled => BORDER_SUBTLE,
                _ => Color::from_rgb(0.67, 0.17, 0.17),
            },
        },
        shadow: Shadow::default(), // Zero neon glow
    }
}

pub fn secondary_button(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => BG_HOVER,
        button::Status::Pressed => BG_CANVAS,
        button::Status::Disabled => BG_SURFACE,
        button::Status::Active => BG_ELEVATED,
    };
    button::Style {
        background: Some(bg.into()),
        text_color: if matches!(status, button::Status::Disabled) {
            TEXT_MUTED
        } else {
            TEXT_PRIMARY
        },
        border: Border {
            color: BORDER_STRONG,
            width: 1.0,
            radius: 7.0.into(),
        },
        shadow: Shadow::default(),
    }
}

pub fn danger_button(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => BG_HOVER,
        _ => BG_ELEVATED,
    };
    button::Style {
        background: Some(bg.into()),
        text_color: ACCENT_BLOOD_TEXT,
        border: Border {
            color: ACCENT_BLOOD,
            width: 1.0,
            radius: 7.0.into(),
        },
        shadow: Shadow::default(),
    }
}

pub fn pill_button(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        if active {
            button::Style {
                background: Some(BG_HOVER.into()),
                text_color: TEXT_PRIMARY,
                border: Border {
                    color: ACCENT_BLOOD,
                    width: 1.0,
                    radius: 6.0.into(),
                },
                shadow: Shadow::default(),
            }
        } else {
            let bg = match status {
                button::Status::Hovered => BG_ELEVATED,
                _ => Color::TRANSPARENT,
            };
            button::Style {
                background: Some(bg.into()),
                text_color: TEXT_SECONDARY,
                border: Border {
                    color: BORDER_SUBTLE,
                    width: 1.0,
                    radius: 6.0.into(),
                },
                shadow: Shadow::default(),
            }
        }
    }
}

pub fn nav_tab_button(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        if active {
            button::Style {
                background: Some(BG_ELEVATED.into()),
                text_color: TEXT_PRIMARY,
                border: Border {
                    color: BORDER_STRONG,
                    width: 1.0,
                    radius: 6.0.into(),
                },
                shadow: Shadow::default(),
            }
        } else {
            let bg = match status {
                button::Status::Hovered => Color::from_rgba(1.0, 1.0, 1.0, 0.03),
                _ => Color::TRANSPARENT,
            };
            button::Style {
                background: Some(bg.into()),
                text_color: TEXT_SECONDARY,
                border: Border {
                    color: Color::TRANSPARENT,
                    width: 1.0,
                    radius: 6.0.into(),
                },
                shadow: Shadow::default(),
            }
        }
    }
}

pub fn ghost_button(_theme: &Theme, status: button::Status) -> button::Style {
    button::Style {
        background: Some(
            match status {
                button::Status::Hovered => BG_HOVER,
                _ => Color::TRANSPARENT,
            }
            .into(),
        ),
        text_color: match status {
            button::Status::Hovered => TEXT_PRIMARY,
            _ => TEXT_MUTED,
        },
        border: Border {
            radius: 5.0.into(),
            ..Default::default()
        },
        shadow: Shadow::default(),
    }
}

pub fn progress_style(_theme: &Theme) -> progress_bar::Style {
    progress_bar::Style {
        background: BG_ELEVATED.into(),
        bar: ACCENT_BLOOD.into(),
        border: Border {
            radius: 4.0.into(),
            width: 0.0,
            color: Color::TRANSPARENT,
        },
    }
}

pub fn dark_input_style(_theme: &Theme, status: text_input::Status) -> text_input::Style {
    let border_color = match status {
        text_input::Status::Focused => BORDER_STRONG,
        text_input::Status::Hovered => BORDER_STRONG,
        _ => BORDER_SUBTLE,
    };
    text_input::Style {
        background: BG_ELEVATED.into(),
        border: Border {
            color: border_color,
            width: 1.0,
            radius: 6.0.into(),
        },
        icon: TEXT_MUTED,
        placeholder: TEXT_MUTED,
        value: TEXT_PRIMARY,
        selection: Color::from_rgba(0.561, 0.114, 0.114, 0.35),
    }
}

/// Recessed matte track housing segmented pills (Profile / Format).
pub fn segmented_track_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(BG_CANVAS.into()),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 7.0.into(),
        },
        ..Default::default()
    }
}

/// Individual segment button inside a `segmented_track_style` container.
pub fn segment_button(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        if active {
            button::Style {
                background: Some(BG_HOVER.into()),
                text_color: TEXT_PRIMARY,
                border: Border {
                    color: ACCENT_BLOOD,
                    width: 1.0,
                    radius: 5.0.into(),
                },
                shadow: Shadow::default(),
            }
        } else {
            let bg = match status {
                button::Status::Hovered => BG_ELEVATED,
                _ => Color::TRANSPARENT,
            };
            button::Style {
                background: Some(bg.into()),
                text_color: match status {
                    button::Status::Hovered => TEXT_PRIMARY,
                    _ => TEXT_SECONDARY,
                },
                border: Border {
                    color: Color::TRANSPARENT,
                    width: 1.0,
                    radius: 5.0.into(),
                },
                shadow: Shadow::default(),
            }
        }
    }
}

/// Unified recessed Output / Destination path bar housing label, path, and Browse button.
pub fn path_bar_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(BG_CANVAS.into()),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 7.0.into(),
        },
        ..Default::default()
    }
}

/// Clean matte toggler (muted oxblood ON, quiet graphite OFF, soft titanium thumb).
pub fn matte_toggler_style(_theme: &Theme, status: toggler::Status) -> toggler::Style {
    match status {
        toggler::Status::Active { is_toggled } | toggler::Status::Hovered { is_toggled } => {
            if is_toggled {
                toggler::Style {
                    background: ACCENT_BLOOD,
                    background_border_width: 1.0,
                    background_border_color: Color::from_rgb(0.66, 0.16, 0.16),
                    foreground: ACCENT_TITANIUM,
                    foreground_border_width: 0.0,
                    foreground_border_color: Color::TRANSPARENT,
                }
            } else {
                toggler::Style {
                    background: BG_HOVER,
                    background_border_width: 1.0,
                    background_border_color: BORDER_STRONG,
                    foreground: TEXT_SECONDARY,
                    foreground_border_width: 0.0,
                    foreground_border_color: Color::TRANSPARENT,
                }
            }
        }
        toggler::Status::Disabled => toggler::Style {
            background: BG_ELEVATED,
            background_border_width: 1.0,
            background_border_color: BORDER_SUBTLE,
            foreground: TEXT_MUTED,
            foreground_border_width: 0.0,
            foreground_border_color: Color::TRANSPARENT,
        },
    }
}

/// Matte Graphene checkbox with optional partial-selection border cue for directories.
pub fn matte_checkbox_style(
    partial: bool,
) -> impl Fn(&Theme, checkbox::Status) -> checkbox::Style {
    move |_theme, status| {
        let is_checked = matches!(
            status,
            checkbox::Status::Active { is_checked: true }
                | checkbox::Status::Hovered { is_checked: true }
                | checkbox::Status::Disabled { is_checked: true }
        );
        let is_hovered = matches!(status, checkbox::Status::Hovered { .. });

        if is_checked {
            checkbox::Style {
                background: if is_hovered {
                    ACCENT_BLOOD_HOVER
                } else {
                    ACCENT_BLOOD
                }
                .into(),
                icon_color: TEXT_PRIMARY,
                border: Border {
                    color: ACCENT_BLOOD_HOVER,
                    width: 1.0,
                    radius: 4.0.into(),
                },
                text_color: Some(TEXT_PRIMARY),
            }
        } else if partial {
            checkbox::Style {
                background: if is_hovered { BG_HOVER } else { BG_ELEVATED }.into(),
                icon_color: ACCENT_BLOOD_TEXT,
                border: Border {
                    color: ACCENT_BLOOD_TEXT,
                    width: 1.5,
                    radius: 4.0.into(),
                },
                text_color: Some(TEXT_PRIMARY),
            }
        } else {
            checkbox::Style {
                background: if is_hovered { BG_HOVER } else { BG_CANVAS }.into(),
                icon_color: TEXT_PRIMARY,
                border: Border {
                    color: if is_hovered {
                        BORDER_STRONG
                    } else {
                        BORDER_SUBTLE
                    },
                    width: 1.0,
                    radius: 4.0.into(),
                },
                text_color: Some(TEXT_PRIMARY),
            }
        }
    }
}
