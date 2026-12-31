use iced::widget::{button, container, text_input};
use iced::{Alignment, Background, Border, Color, Shadow, Vector};
use upn_shared::{ConnectionState, TextDirection};

pub const BG_PRIMARY: Color = Color::from_rgb(0.043, 0.059, 0.090); // #0B0F17
pub const BG_CARD: Color = Color::from_rgb(0.071, 0.094, 0.141); // #121824
pub const BG_ELEVATED: Color = Color::from_rgb(0.102, 0.133, 0.196); // #1A2232
pub const BORDER_SUBTLE: Color = Color::from_rgb(0.145, 0.192, 0.267); // #253144
pub const TEXT_PRIMARY: Color = Color::from_rgb(0.945, 0.961, 0.976); // #F1F5F9
pub const TEXT_MUTED: Color = Color::from_rgb(0.580, 0.639, 0.722); // #94A3B8
pub const ACCENT_CYAN: Color = Color::from_rgb(0.024, 0.714, 0.831); // #06B6D4
pub const ACCENT_CYAN_HOVER: Color = Color::from_rgb(0.133, 0.827, 0.933); // #22D3EE
pub const STATUS_CONNECTED: Color = Color::from_rgb(0.063, 0.725, 0.506); // #10B981
pub const STATUS_WARNING: Color = Color::from_rgb(0.961, 0.620, 0.043); // #F59E0B
pub const STATUS_ERROR: Color = Color::from_rgb(0.937, 0.267, 0.267); // #EF4444

pub fn card_style(_theme: &iced::Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_CARD)),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 14.0.into(),
        },
        shadow: Shadow {
            color: Color::from_rgba(0.0, 0.0, 0.0, 0.35),
            offset: Vector::new(0.0, 6.0),
            blur_radius: 18.0,
        },
        text_color: Some(TEXT_PRIMARY),
    }
}

pub fn hero_card_style(state: ConnectionState) -> impl Fn(&iced::Theme) -> container::Style {
    let accent = status_color(state);
    move |_theme: &iced::Theme| container::Style {
        background: Some(Background::Color(BG_CARD)),
        border: Border {
            color: Color::from_rgba(accent.r, accent.g, accent.b, 0.45),
            width: 1.5,
            radius: 16.0.into(),
        },
        shadow: Shadow {
            color: Color::from_rgba(accent.r, accent.g, accent.b, 0.12),
            offset: Vector::new(0.0, 8.0),
            blur_radius: 24.0,
        },
        text_color: Some(TEXT_PRIMARY),
    }
}

pub fn badge_style(color: Color) -> impl Fn(&iced::Theme) -> container::Style {
    move |_theme: &iced::Theme| container::Style {
        background: Some(Background::Color(Color::from_rgba(
            color.r, color.g, color.b, 0.14,
        ))),
        border: Border {
            color: Color::from_rgba(color.r, color.g, color.b, 0.4),
            width: 1.0,
            radius: 999.0.into(),
        },
        text_color: Some(color),
        ..Default::default()
    }
}

/// Card used for the TUN fallback notice on Home: the regular card with an
/// amber rim so the fallback reason is hard to miss.
pub fn warning_banner_style(_theme: &iced::Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_CARD)),
        border: Border {
            color: Color::from_rgba(STATUS_WARNING.r, STATUS_WARNING.g, STATUS_WARNING.b, 0.55),
            width: 1.0,
            radius: 12.0.into(),
        },
        shadow: Shadow {
            color: Color::from_rgba(STATUS_WARNING.r, STATUS_WARNING.g, STATUS_WARNING.b, 0.10),
            offset: Vector::new(0.0, 4.0),
            blur_radius: 14.0,
        },
        text_color: Some(TEXT_PRIMARY),
    }
}

pub fn primary_button_style(_theme: &iced::Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => ACCENT_CYAN_HOVER,
        button::Status::Disabled => BG_ELEVATED,
        button::Status::Active => ACCENT_CYAN,
    };
    let fg = match status {
        button::Status::Disabled => TEXT_MUTED,
        _ => BG_PRIMARY,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: fg,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 10.0.into(),
        },
        shadow: Shadow::default(),
    }
}

pub fn secondary_button_style(_theme: &iced::Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => Color::from_rgb(0.141, 0.184, 0.267),
        _ => BG_ELEVATED,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: TEXT_PRIMARY,
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 10.0.into(),
        },
        shadow: Shadow::default(),
    }
}

pub fn danger_button_style(_theme: &iced::Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => Color::from_rgb(0.973, 0.365, 0.365),
        _ => STATUS_ERROR,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: TEXT_PRIMARY,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 10.0.into(),
        },
        shadow: Shadow::default(),
    }
}

pub fn nav_button_style(active: bool) -> impl Fn(&iced::Theme, button::Status) -> button::Style {
    move |_theme: &iced::Theme, status: button::Status| {
        let bg = if active {
            Color::from_rgba(ACCENT_CYAN.r, ACCENT_CYAN.g, ACCENT_CYAN.b, 0.16)
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
            BG_ELEVATED
        } else {
            Color::TRANSPARENT
        };
        let border_color = if active {
            Color::from_rgba(ACCENT_CYAN.r, ACCENT_CYAN.g, ACCENT_CYAN.b, 0.45)
        } else {
            Color::TRANSPARENT
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: if active { ACCENT_CYAN } else { TEXT_MUTED },
            border: Border {
                color: border_color,
                width: 1.0,
                radius: 10.0.into(),
            },
            shadow: Shadow::default(),
        }
    }
}

pub fn input_style(_theme: &iced::Theme, status: text_input::Status) -> text_input::Style {
    let border_color = match status {
        text_input::Status::Focused => ACCENT_CYAN,
        text_input::Status::Hovered => Color::from_rgb(0.24, 0.31, 0.42),
        _ => BORDER_SUBTLE,
    };
    text_input::Style {
        background: Background::Color(BG_PRIMARY),
        border: Border {
            color: border_color,
            width: 1.0,
            radius: 10.0.into(),
        },
        icon: TEXT_MUTED,
        placeholder: TEXT_MUTED,
        value: TEXT_PRIMARY,
        selection: Color::from_rgba(ACCENT_CYAN.r, ACCENT_CYAN.g, ACCENT_CYAN.b, 0.35),
    }
}

pub fn status_color(state: ConnectionState) -> Color {
    match state {
        ConnectionState::Connected | ConnectionState::DataPlaneOperational => STATUS_CONNECTED,
        ConnectionState::Connecting
        | ConnectionState::EndpointReachable
        | ConnectionState::SessionEstablishing
        | ConnectionState::Authenticated
        | ConnectionState::Reconnecting
        | ConnectionState::Disconnecting => STATUS_WARNING,
        ConnectionState::Error => STATUS_ERROR,
        ConnectionState::Disconnected => TEXT_MUTED,
    }
}

pub fn ltr_isolate(val: &str) -> String {
    val.to_string()
}

pub fn align_for(dir: TextDirection) -> Alignment {
    match dir {
        TextDirection::Rtl => Alignment::End,
        TextDirection::Ltr => Alignment::Start,
    }
}
