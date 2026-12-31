//! Colors and widget styles for the liquid-glass desktop UI.
//!
//! The wallpaper, the glass surfaces and their refraction are rendered by the
//! compositor (`liquid-rust` through the patched `iced_wgpu`); the iced widgets drawn
//! on top stay transparent so the glass shows through. Only text, small translucent
//! pills and input fields are painted by iced itself.

use iced::widget::{button, container, text_input};
use iced::{Alignment, Background, Border, Color};
use upn_shared::{ConnectionState, TextDirection};

pub const TEXT_PRIMARY: Color = Color::from_rgb(0.957, 0.969, 0.988); // #F4F7FC
pub const TEXT_MUTED: Color = Color::from_rgba(0.788, 0.847, 0.925, 0.72); // #C9D8EC at 72 %
pub const TEXT_DIM: Color = Color::from_rgba(0.788, 0.847, 0.925, 0.50);
pub const ACCENT_CYAN: Color = Color::from_rgb(0.133, 0.827, 0.933); // #22D3EE
pub const STATUS_CONNECTED: Color = Color::from_rgb(0.204, 0.827, 0.600); // #34D399
pub const STATUS_WARNING: Color = Color::from_rgb(0.984, 0.749, 0.141); // #FBBF24
pub const STATUS_ERROR: Color = Color::from_rgb(0.973, 0.443, 0.443); // #F87171

/// A fully transparent container: the glass behind it is the background.
pub fn transparent(_theme: &iced::Theme) -> container::Style {
    container::Style {
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

/// A translucent pill (status badges, small tags) painted on top of the glass.
pub fn badge_style(color: Color) -> impl Fn(&iced::Theme) -> container::Style {
    move |_theme: &iced::Theme| container::Style {
        background: Some(Background::Color(Color::from_rgba(
            color.r, color.g, color.b, 0.16,
        ))),
        border: Border {
            color: Color::from_rgba(color.r, color.g, color.b, 0.42),
            width: 1.0,
            radius: 999.0.into(),
        },
        text_color: Some(color),
        ..Default::default()
    }
}

/// Row / section background used inside a glass panel (a touch lighter than the glass).
pub fn row_style(_theme: &iced::Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::from_rgba(1.0, 1.0, 1.0, 0.06))),
        border: Border {
            color: Color::from_rgba(1.0, 1.0, 1.0, 0.10),
            width: 1.0,
            radius: 14.0.into(),
        },
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

pub fn primary_button_style(_theme: &iced::Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => {
            Color::from_rgba(0.36, 0.89, 0.96, 0.92)
        }
        button::Status::Disabled => Color::from_rgba(1.0, 1.0, 1.0, 0.10),
        button::Status::Active => Color::from_rgba(0.133, 0.827, 0.933, 0.86),
    };
    let fg = match status {
        button::Status::Disabled => TEXT_MUTED,
        _ => Color::from_rgb(0.03, 0.07, 0.12),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: fg,
        border: Border {
            color: Color::from_rgba(1.0, 1.0, 1.0, 0.25),
            width: 1.0,
            radius: 12.0.into(),
        },
        shadow: Default::default(),
        snap: false,
    }
}

pub fn secondary_button_style(_theme: &iced::Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => Color::from_rgba(1.0, 1.0, 1.0, 0.20),
        button::Status::Disabled => Color::from_rgba(1.0, 1.0, 1.0, 0.06),
        button::Status::Active => Color::from_rgba(1.0, 1.0, 1.0, 0.12),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: TEXT_PRIMARY,
        border: Border {
            color: Color::from_rgba(1.0, 1.0, 1.0, 0.20),
            width: 1.0,
            radius: 12.0.into(),
        },
        shadow: Default::default(),
        snap: false,
    }
}

pub fn danger_button_style(_theme: &iced::Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => {
            Color::from_rgba(0.99, 0.55, 0.55, 0.90)
        }
        button::Status::Disabled => Color::from_rgba(1.0, 1.0, 1.0, 0.08),
        button::Status::Active => Color::from_rgba(0.94, 0.34, 0.34, 0.84),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: Color::from_rgb(1.0, 0.98, 0.98),
        border: Border {
            color: Color::from_rgba(1.0, 1.0, 1.0, 0.22),
            width: 1.0,
            radius: 12.0.into(),
        },
        shadow: Default::default(),
        snap: false,
    }
}

/// Text-only button used for the nav tabs; the glass pill behind the active tab is
/// drawn by the compositor, so the button itself is always transparent.
pub fn nav_button_style(active: bool) -> impl Fn(&iced::Theme, button::Status) -> button::Style {
    move |_theme: &iced::Theme, status: button::Status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: if hovered && !active {
                Some(Background::Color(Color::from_rgba(1.0, 1.0, 1.0, 0.08)))
            } else {
                None
            },
            text_color: if active { TEXT_PRIMARY } else { TEXT_MUTED },
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: 999.0.into(),
            },
            shadow: Default::default(),
            snap: false,
        }
    }
}

pub fn input_style(_theme: &iced::Theme, status: text_input::Status) -> text_input::Style {
    let border_color = match status {
        text_input::Status::Focused { .. } => Color::from_rgba(0.133, 0.827, 0.933, 0.85),
        text_input::Status::Hovered => Color::from_rgba(1.0, 1.0, 1.0, 0.30),
        _ => Color::from_rgba(1.0, 1.0, 1.0, 0.16),
    };
    text_input::Style {
        background: Background::Color(Color::from_rgba(0.02, 0.03, 0.07, 0.42)),
        border: Border {
            color: border_color,
            width: 1.0,
            radius: 12.0.into(),
        },
        placeholder: TEXT_DIM,
        value: TEXT_PRIMARY,
        selection: Color::from_rgba(0.133, 0.827, 0.933, 0.35),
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
