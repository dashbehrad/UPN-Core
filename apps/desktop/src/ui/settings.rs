use iced::widget::{button, checkbox, column, container, row, scrollable, text, text_input, Space};
use iced::{Element, Length};
use serde::{Deserialize, Serialize};
use upn_shared::{ConnectionMode, Localizer, TransportMode};

use crate::theme::{
    align_for, badge_style, card_style, input_style, primary_button_style, secondary_button_style,
    STATUS_ERROR, STATUS_WARNING, TEXT_MUTED, TEXT_PRIMARY,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppPreferences {
    pub minimize_to_tray: bool,
    pub auto_reconnect: bool,
}

impl Default for AppPreferences {
    fn default() -> Self {
        Self {
            minimize_to_tray: true,
            auto_reconnect: true,
        }
    }
}

pub struct SettingsView<'a> {
    pub loc: Localizer,
    pub current_mode: ConnectionMode,
    pub transport: TransportMode,
    pub dpi_vector: &'a str,
    pub split_mode: &'a str,
    pub split_selected_input: &'a str,
    pub prefs: &'a AppPreferences,
    pub feedback: Option<&'a str>,
}

pub struct SettingsCallbacks<'a, Message> {
    pub on_select_mode: Box<dyn Fn(ConnectionMode) -> Message + 'a>,
    pub on_select_transport: Box<dyn Fn(TransportMode) -> Message + 'a>,
    pub on_select_dpi: Box<dyn Fn(String) -> Message + 'a>,
    pub on_select_split_mode: Box<dyn Fn(String) -> Message + 'a>,
    pub on_split_input: Box<dyn Fn(String) -> Message + 'a>,
    pub on_save_split: Message,
    pub on_toggle_tray: Box<dyn Fn(bool) -> Message + 'a>,
    pub on_toggle_reconnect: Box<dyn Fn(bool) -> Message + 'a>,
}

const DPI_VECTORS: [(&str, &str); 10] = [
    ("auto", "Auto — triple TLS records, OOB byte, paced uplink"),
    ("off", "Off — no DPI mutation"),
    ("sni-oob", "SNI split + OOB"),
    ("sni-tag-oob", "SNI extension tag split + OOB"),
    ("cipher-oob", "Cipher pivot split + OOB"),
    ("double-oob", "Double split + dual OOB"),
    ("triple-records", "Triple TLS records + OOB"),
    ("fibonacci-records", "Fibonacci record sizes + OOB"),
    ("micro-fragments", "Micro TCP fragments"),
    ("preamble-burst", "Empty-record preamble burst + OOB"),
];

fn dpi_label(name: &str) -> &'static str {
    DPI_VECTORS
        .iter()
        .find(|(id, _)| *id == name)
        .map(|(_, label)| *label)
        .unwrap_or(DPI_VECTORS[0].1)
}

fn next_dpi_vector(name: &str) -> &'static str {
    let idx = DPI_VECTORS
        .iter()
        .position(|(id, _)| *id == name)
        .unwrap_or(0);
    DPI_VECTORS[(idx + 1) % DPI_VECTORS.len()].0
}

pub fn view<'a, Message: Clone + 'a>(
    settings: SettingsView<'a>,
    callbacks: SettingsCallbacks<'a, Message>,
) -> Element<'a, Message> {
    let align = align_for(settings.loc.dir());
    let mode_card = container(
        column![
            text(settings.loc.t("settings.mode")).size(16).color(TEXT_PRIMARY),
            row![
                button(text(settings.loc.t("settings.mode_proxy")).size(14))
                    .padding([9, 18])
                    .style(if settings.current_mode == ConnectionMode::SystemProxy { primary_button_style } else { secondary_button_style })
                    .on_press((callbacks.on_select_mode)(ConnectionMode::SystemProxy)),
                button(text(settings.loc.t("settings.mode_tun")).size(14))
                    .padding([9, 18])
                    .style(if settings.current_mode == ConnectionMode::Tun { primary_button_style } else { secondary_button_style })
                    .on_press((callbacks.on_select_mode)(ConnectionMode::Tun)),
            ].spacing(10),
            if settings.current_mode == ConnectionMode::SystemProxy {
                text(settings.loc.t("settings.mode_proxy_note")).size(12).color(STATUS_WARNING)
            } else { text("").size(12) },
            Space::with_height(8),
            text("Connection Transport").size(14).color(TEXT_PRIMARY),
            row![
                button(text("TCP").size(14)).padding([9, 18])
                    .style(if settings.transport == TransportMode::Tcp { primary_button_style } else { secondary_button_style })
                    .on_press((callbacks.on_select_transport)(TransportMode::Tcp)),
                button(text("WSS (TLS)").size(14)).padding([9, 18])
                    .style(if settings.transport == TransportMode::Wss { primary_button_style } else { secondary_button_style })
                    .on_press((callbacks.on_select_transport)(TransportMode::Wss)),
            ].spacing(10),
            text(match settings.transport {
                TransportMode::Tcp => "TCP tunnel (UPN1): maximum compatibility, works through most firewalls and proxies.",
                TransportMode::Wss => "TLS WebSocket tunnel (wss://): encrypted WebSocket over TLS, ideal for networks that block QUIC or inspect plain WebSocket.",
            }).size(12).color(TEXT_MUTED),
            Space::with_height(8),
            text("DPI Evasion").size(14).color(TEXT_PRIMARY),
            button(text(format!("DPI vector: {}", dpi_label(settings.dpi_vector))).size(14))
                .padding([9, 18]).style(secondary_button_style)
                .on_press((callbacks.on_select_dpi)(next_dpi_vector(settings.dpi_vector).to_string())),
            text("Splits the first TLS ClientHello and sends a TCP urgent (OOB) byte to bypass SNI-based DPI. Auto also reframes the ClientHello into multiple TLS records and paces early uplink data. Applies to new connections.")
                .size(12).color(TEXT_MUTED),
        ].align_x(align).spacing(8),
    ).padding(16).width(Length::Fill).style(card_style);

    let split_selected_section: Element<'a, Message> = if settings.split_mode == "selected" {
        column![
            text_input(
                "Apps to tunnel (comma-separated, e.g. chrome.exe, firefox.exe)",
                settings.split_selected_input
            )
            .on_input(callbacks.on_split_input)
            .style(input_style)
            .padding(10),
            button(text("Save selected apps").size(14))
                .padding([9, 18])
                .style(secondary_button_style)
                .on_press(callbacks.on_save_split),
        ]
        .spacing(8)
        .into()
    } else {
        text("").size(1).into()
    };

    let split_card = container(column![
        text("Split Tunneling").size(16).color(TEXT_PRIMARY),
        text("Choose which apps use the UPN tunnel.").size(12).color(TEXT_MUTED),
        row![
            button(text("All apps").size(14)).padding([9, 18])
                .style(if settings.split_mode == "all" { primary_button_style } else { secondary_button_style })
                .on_press((callbacks.on_select_split_mode)("all".to_string())),
            button(text("Only selected").size(14)).padding([9, 18])
                .style(if settings.split_mode == "selected" { primary_button_style } else { secondary_button_style })
                .on_press((callbacks.on_select_split_mode)("selected".to_string())),
            button(text("Smart (.ir / IR bypass)").size(14)).padding([9, 18])
                .style(if settings.split_mode == "smart" { primary_button_style } else { secondary_button_style })
                .on_press((callbacks.on_select_split_mode)("smart".to_string())),
        ].spacing(10),
        split_selected_section,
        text(match settings.split_mode {
            "selected" => "Only the listed applications use the UPN tunnel; all other apps connect directly. If the list is empty every app is tunneled.",
            "smart" => "Smart tunneling bypasses .ir domains, Iranian IP ranges and known Iranian apps; everything else uses the UPN tunnel.",
            _ => "All applications use the UPN tunnel.",
        }).size(12).color(TEXT_MUTED),
    ].align_x(align).spacing(8)).padding(16).width(Length::Fill).style(card_style);

    let dns_card = container(column![
        text(settings.loc.t("settings.dns")).size(16).color(TEXT_PRIMARY),
        text("DNS settings apply to the Android VPN. Desktop apps use system DNS and the local proxy; DNS settings are not configurable here.")
            .size(13).color(TEXT_MUTED),
    ].align_x(align).spacing(8)).padding(16).width(Length::Fill).style(card_style);

    let preferences = container(
        column![
            checkbox(
                settings.loc.t("settings.minimize_tray"),
                settings.prefs.minimize_to_tray
            )
            .on_toggle(callbacks.on_toggle_tray),
            checkbox(
                settings.loc.t("settings.auto_reconnect"),
                settings.prefs.auto_reconnect
            )
            .on_toggle(callbacks.on_toggle_reconnect),
        ]
        .align_x(align)
        .spacing(10),
    )
    .padding(16)
    .width(Length::Fill)
    .style(card_style);

    let mut root = column![
        text(settings.loc.t("settings.title"))
            .size(22)
            .color(TEXT_PRIMARY),
        mode_card,
        split_card,
        dns_card,
        preferences,
    ]
    .align_x(align)
    .spacing(12);
    if let Some(msg) = settings.feedback {
        root = root.push(
            container(text(msg).size(13).color(STATUS_ERROR))
                .padding(12)
                .width(Length::Fill)
                .style(badge_style(STATUS_ERROR)),
        );
    }
    scrollable(root).into()
}
