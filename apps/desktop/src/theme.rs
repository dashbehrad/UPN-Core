use iced::widget::container;
use iced::{Alignment, Background, Border, Color};
use upn_shared::{ConnectionState, TextDirection};

pub const BG_PRIMARY: Color = Color::from_rgb(0.043, 0.059, 0.090); // #0B0F17
pub const BG_CARD: Color = Color::from_rgb(0.071, 0.094, 0.141); // #121824
pub const BG_ELEVATED: Color = Color::from_rgb(0.102, 0.133, 0.196); // #1A2232
pub const BORDER_SUBTLE: Color = Color::from_rgb(0.122, 0.161, 0.216); // #1F2937
pub const TEXT_PRIMARY: Color = Color::from_rgb(0.945, 0.961, 0.976); // #F1F5F9
pub const TEXT_MUTED: Color = Color::from_rgb(0.580, 0.639, 0.722); // #94A3B8
pub const ACCENT_CYAN: Color = Color::from_rgb(0.024, 0.714, 0.831); // #06B6D4
pub const STATUS_CONNECTED: Color = Color::from_rgb(0.063, 0.725, 0.506); // #10B981
pub const STATUS_WARNING: Color = Color::from_rgb(0.961, 0.620, 0.043); // #F59E0B
pub const STATUS_ERROR: Color = Color::from_rgb(0.937, 0.267, 0.267); // #EF4444

pub fn card_style(_theme: &iced::Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_CARD)),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 12.0.into(),
        },
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

pub fn status_color(state: ConnectionState) -> Color {
    match state {
        ConnectionState::Connected => STATUS_CONNECTED,
        ConnectionState::Connecting | ConnectionState::Reconnecting | ConnectionState::Disconnecting => {
            STATUS_WARNING
        }
        ConnectionState::Error => STATUS_ERROR,
        ConnectionState::Disconnected => TEXT_MUTED,
    }
}

/// Wraps technical values (IPs, ports, URLs, fingerprints) in Unicode LRI/PDI isolates
/// so they render left-to-right cleanly inside Persian RTL sentences.
pub fn ltr_isolate(val: &str) -> String {
    format!("\u{2066}{val}\u{2069}")
}

pub fn align_for(dir: TextDirection) -> Alignment {
    match dir {
        TextDirection::Rtl => Alignment::End,
        TextDirection::Ltr => Alignment::Start,
    }
}
