use iced::widget::{button, checkbox, column, container, row, scrollable, text, text_input, Space};
use iced::{Element, Length};
use upn_shared::{ConnectionMode, DnsState, Localizer, TransportMode};

use crate::theme::{
    align_for, badge_style, card_style, input_style, ltr_isolate, primary_button_style,
    secondary_button_style, STATUS_ERROR, STATUS_WARNING, TEXT_MUTED, TEXT_PRIMARY,
};

pub struct AppPreferences {
    pub launch_at_startup: bool,
    pub minimize_to_tray: bool,
    pub auto_reconnect: bool,
    pub start_minimized: bool,
    pub kill_switch: bool,
}

impl Default for AppPreferences {
    fn default() -> Self {
        Self {
            launch_at_startup: false,
            minimize_to_tray: true,
            auto_reconnect: true,
            start_minimized: false,
            kill_switch: false,
        }
    }
}

#[allow(clippy::too_many_arguments)]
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
    loc: Localizer,
    current_mode: ConnectionMode,
    transport: TransportMode,
    dpi_vector: &'a str,
    split_mode: &'a str,
    split_selected_input: &'a str,
    dns_state: &'a DnsState,
    dns_mode_custom: bool,
    p_v4: &'a str,
    s_v4: &'a str,
    p_v6: &'a str,
    s_v6: &'a str,
    prefs: &'a AppPreferences,
    feedback: Option<&'a str>,
    on_select_mode: impl Fn(ConnectionMode) -> Message + 'a,
    on_select_transport: impl Fn(TransportMode) -> Message + 'a,
    on_select_dpi: impl Fn(String) -> Message + 'a,
    on_select_split_mode: impl Fn(String) -> Message + 'a,
    on_split_input: impl Fn(String) -> Message + 'a,
    on_save_split: Message,
    on_toggle_dns_custom: impl Fn(bool) -> Message + 'a,
    on_pv4: impl Fn(String) -> Message + 'a,
    on_sv4: impl Fn(String) -> Message + 'a,
    on_pv6: impl Fn(String) -> Message + 'a,
    on_sv6: impl Fn(String) -> Message + 'a,
    on_save_dns: Message,
    on_toggle_startup: impl Fn(bool) -> Message + 'a,
    on_toggle_tray: impl Fn(bool) -> Message + 'a,
    on_toggle_reconnect: impl Fn(bool) -> Message + 'a,
    on_toggle_start_min: impl Fn(bool) -> Message + 'a,
    on_toggle_kill_switch: impl Fn(bool) -> Message + 'a,
) -> Element<'a, Message> {
    let align = align_for(loc.dir());

    let mode_card = container(
        column![
            text(loc.t("settings.mode")).size(16).color(TEXT_PRIMARY),
            row![
                button(text(loc.t("settings.mode_proxy")).size(14))
                    .padding([9, 18])
                    .style(if current_mode == ConnectionMode::SystemProxy {
                        primary_button_style
                    } else {
                        secondary_button_style
                    })
                    .on_press(on_select_mode(ConnectionMode::SystemProxy)),
                button(text(loc.t("settings.mode_tun")).size(14))
                    .padding([9, 18])
                    .style(if current_mode == ConnectionMode::Tun {
                        primary_button_style
                    } else {
                        secondary_button_style
                    })
                    .on_press(on_select_mode(ConnectionMode::Tun)),
            ]
            .spacing(10),
            if current_mode == ConnectionMode::SystemProxy {
                text(loc.t("settings.mode_proxy_note"))
                    .size(12)
                    .color(STATUS_WARNING)
            } else {
                text("").size(12)
            },
            Space::with_height(8),
            text("Connection Transport")
                .size(14)
                .color(TEXT_PRIMARY),
            row![
                button(text("TCP").size(14))
                    .padding([9, 18])
                    .style(if transport == TransportMode::Tcp {
                        primary_button_style
                    } else {
                        secondary_button_style
                    })
                    .on_press(on_select_transport(TransportMode::Tcp)),
                button(text("WSS (TLS)").size(14))
                    .padding([9, 18])
                    .style(if transport == TransportMode::Wss {
                        primary_button_style
                    } else {
                        secondary_button_style
                    })
                    .on_press(on_select_transport(TransportMode::Wss)),
            ]
            .spacing(10),
            text(match transport {
                TransportMode::Tcp => {
                    "TCP tunnel (UPN1): maximum compatibility, works through most firewalls and proxies."
                }
                TransportMode::Wss => {
                    "TLS WebSocket tunnel (wss://): encrypted WebSocket over TLS, ideal for networks that block QUIC or inspect plain WebSocket."
                }
            })
            .size(12)
            .color(TEXT_MUTED),
            Space::with_height(8),
            text("DPI Evasion").size(14).color(TEXT_PRIMARY),
            button(
                text(format!("DPI vector: {}", dpi_label(dpi_vector))).size(14),
            )
            .padding([9, 18])
            .style(secondary_button_style)
            .on_press(on_select_dpi(next_dpi_vector(dpi_vector).to_string())),
            text(
                "Splits the first TLS ClientHello and sends a TCP urgent (OOB) byte to bypass SNI-based DPI. Auto also reframes the ClientHello into multiple TLS records and paces early uplink data. Applies to new connections.",
            )
            .size(12)
            .color(TEXT_MUTED),
        ]
        .align_x(align)
        .spacing(8),
    )
    .padding(16)
    .width(Length::Fill)
    .style(card_style);

    let effective_dns = ltr_isolate(&format!(
        "v4: {} / {} | v6: {}",
        dns_state.effective.primary_v4,
        dns_state.effective.secondary_v4,
        dns_state.effective.primary_v6
    ));

    let dns_card = container(
        column![
            text(loc.t("settings.dns")).size(16).color(TEXT_PRIMARY),
            text(format!(
                "{}: {}",
                loc.t("settings.dns_effective"),
                effective_dns
            ))
            .size(13)
            .color(TEXT_MUTED),
            checkbox(loc.t("settings.dns_custom"), dns_mode_custom).on_toggle(on_toggle_dns_custom),
            text_input(loc.t("settings.dns_primary_v4"), p_v4)
                .on_input(on_pv4)
                .style(input_style)
                .padding(10),
            text_input(loc.t("settings.dns_secondary_v4"), s_v4)
                .on_input(on_sv4)
                .style(input_style)
                .padding(10),
            text_input(loc.t("settings.dns_primary_v6"), p_v6)
                .on_input(on_pv6)
                .style(input_style)
                .padding(10),
            text_input(loc.t("settings.dns_secondary_v6"), s_v6)
                .on_input(on_sv6)
                .style(input_style)
                .padding(10),
            button(text(loc.t("action.save")).size(14))
                .padding([10, 22])
                .style(primary_button_style)
                .on_press(on_save_dns),
        ]
        .align_x(align)
        .spacing(8),
    )
    .padding(16)
    .width(Length::Fill)
    .style(card_style);

    let split_selected_section: Element<'a, Message> = if split_mode == "selected" {
        column![
            text_input(
                "Apps to tunnel (comma-separated, e.g. chrome.exe, firefox.exe)",
                split_selected_input,
            )
            .on_input(on_split_input)
            .style(input_style)
            .padding(10),
            button(text("Save selected apps").size(14))
                .padding([9, 18])
                .style(secondary_button_style)
                .on_press(on_save_split),
        ]
        .spacing(8)
        .into()
    } else {
        text("").size(1).into()
    };

    let split_card = container(
        column![
            text("Split Tunneling").size(16).color(TEXT_PRIMARY),
            text("Choose which apps use the UPN tunnel.").size(12).color(TEXT_MUTED),
            row![
                button(text("All apps").size(14))
                    .padding([9, 18])
                    .style(if split_mode == "all" {
                        primary_button_style
                    } else {
                        secondary_button_style
                    })
                    .on_press(on_select_split_mode("all".to_string())),
                button(text("Only selected").size(14))
                    .padding([9, 18])
                    .style(if split_mode == "selected" {
                        primary_button_style
                    } else {
                        secondary_button_style
                    })
                    .on_press(on_select_split_mode("selected".to_string())),
                button(text("Smart (.ir / IR bypass)").size(14))
                    .padding([9, 18])
                    .style(if split_mode == "smart" {
                        primary_button_style
                    } else {
                        secondary_button_style
                    })
                    .on_press(on_select_split_mode("smart".to_string())),
            ]
            .spacing(10),
            split_selected_section,
            text(match split_mode {
                "selected" => {
                    "Only the listed applications use the UPN tunnel; all other apps connect directly. If the list is empty every app is tunneled."
                }
                "smart" => {
                    "Smart tunneling bypasses .ir domains, Iranian IP ranges and known Iranian apps; everything else uses the UPN tunnel."
                }
                _ => "All applications use the UPN tunnel.",
            })
            .size(12)
            .color(TEXT_MUTED),
        ]
        .align_x(align)
        .spacing(8),
    )
    .padding(16)
    .width(Length::Fill)
    .style(card_style);

    let extra_card = container(
        column![
            checkbox(loc.t("settings.startup"), prefs.launch_at_startup)
                .on_toggle(on_toggle_startup),
            checkbox(loc.t("settings.minimize_tray"), prefs.minimize_to_tray)
                .on_toggle(on_toggle_tray),
            checkbox(loc.t("settings.auto_reconnect"), prefs.auto_reconnect)
                .on_toggle(on_toggle_reconnect),
            checkbox(loc.t("settings.start_minimized"), prefs.start_minimized)
                .on_toggle(on_toggle_start_min),
            checkbox(loc.t("settings.kill_switch"), prefs.kill_switch)
                .on_toggle(on_toggle_kill_switch),
        ]
        .align_x(align)
        .spacing(10),
    )
    .padding(16)
    .width(Length::Fill)
    .style(card_style);

    let mut root = column![
        text(loc.t("settings.title")).size(22).color(TEXT_PRIMARY),
        mode_card,
        split_card,
        dns_card,
        extra_card,
    ]
    .align_x(align)
    .spacing(12);

    if let Some(msg) = feedback {
        root = root.push(
            container(text(msg).size(13).color(STATUS_ERROR))
                .padding(12)
                .width(Length::Fill)
                .style(badge_style(STATUS_ERROR)),
        );
    }

    scrollable(root).into()
}
