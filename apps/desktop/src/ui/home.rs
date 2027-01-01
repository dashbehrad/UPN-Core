use iced::advanced::Widget as _;
use iced::widget::{button, column, container, row, text, Space};
use iced::{Alignment, Color, Element, Length};
use upn_shared::{
    ConnectionMode, ConnectionState, Localizer, MetricsSnapshot, ProfileSummary, StatusSnapshot,
    TransportMode,
};

use crate::theme::{
    align_for, badge_style, ltr_isolate, secondary_button_style, status_color, transparent,
    STATUS_ERROR, STATUS_WARNING, TEXT_MUTED, TEXT_PRIMARY,
};
use crate::ui::equal_row::EqualHeightRow;
use crate::ui::glass::{id, Glass, GlassMaterial};

/// Result of the last on-demand ping, as shown on Home.
#[derive(Debug, Clone)]
pub enum PingOutcome {
    Success {
        rtt_ms: i64,
        target: String,
        via: String,
    },
    /// Failure reason exactly as the daemon / IPC layer reported it.
    Failure { detail: String },
}

/// Ping UI state: whether a ping is in flight and the last finished outcome.
#[derive(Debug, Clone, Default)]
pub struct PingDisplay {
    pub pending: bool,
    pub outcome: Option<PingOutcome>,
}

pub struct HomeView<'a> {
    pub loc: Localizer,
    pub status: &'a StatusSnapshot,
    pub metrics: &'a MetricsSnapshot,
    pub active_profile: Option<&'a ProfileSummary>,
    pub ping: &'a PingDisplay,
}

pub struct HomeCallbacks<Message> {
    pub on_connect: Message,
    pub on_disconnect: Message,
    pub on_cancel: Message,
    pub on_open_configs: Message,
    pub on_ping: Message,
}

/// Tint of the Connect glass toggle for a given connection state: cyan when it can
/// connect, amber while connecting, green when connected, muted while disconnecting.
/// `can_connect` is true when an active profile exists or the mode needs none (Desync).
pub fn connect_material(state: ConnectionState, can_connect: bool) -> GlassMaterial {
    match state {
        ConnectionState::Connected | ConnectionState::DataPlaneOperational => {
            GlassMaterial::tint(0x30D158, 0.84)
        }
        ConnectionState::Connecting
        | ConnectionState::EndpointReachable
        | ConnectionState::SessionEstablishing
        | ConnectionState::Authenticated
        | ConnectionState::Reconnecting => GlassMaterial::tint(0xFBBF24, 0.74),
        ConnectionState::Disconnecting => GlassMaterial::tint(0x94A3B8, 0.45),
        ConnectionState::Disconnected | ConnectionState::Error => {
            if can_connect {
                GlassMaterial::tint(0x22D3EE, 0.80)
            } else {
                GlassMaterial::tint(0x94A3B8, 0.40)
            }
        }
    }
}

/// The Connect glass toggle is the only surface whose own background is a tinted glass;
/// its iced button stays transparent so the glass provides the fill.
fn connect_button_style(_theme: &iced::Theme, status: button::Status) -> button::Style {
    let background = match status {
        button::Status::Hovered | button::Status::Pressed => Some(iced::Background::Color(
            Color::from_rgba(1.0, 1.0, 1.0, 0.08),
        )),
        _ => None,
    };
    button::Style {
        background,
        text_color: Color::from_rgb(1.0, 1.0, 1.0),
        border: iced::Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 999.0.into(),
        },
        shadow: Default::default(),
        snap: false,
    }
}

fn kv_row<'a, Message: 'a>(label: &'a str, value: String, color: Color) -> Element<'a, Message> {
    row![
        text(label).size(13).color(TEXT_MUTED),
        Space::new().width(Length::Fill),
        text(value).size(13).color(color),
    ]
    .align_y(Alignment::Center)
    ._boxed()
}

/// Human-readable text for a failed ping: the daemon sends "not connected" or
/// "ping timed out" / an error string, and the IPC client reports its own
/// timeout as an error containing "timed out".
fn ping_failure_text(loc: Localizer, detail: &str) -> String {
    let detail = detail.trim();
    let lower = detail.to_lowercase();
    if detail.is_empty() || lower == "not connected" {
        loc.t("home.ping_not_connected").to_string()
    } else if lower.contains("timed out") || lower.contains("timeout") {
        loc.t("home.ping_timeout").to_string()
    } else {
        detail.to_string()
    }
}

pub fn view<'a, Message: Clone + 'a>(
    home: HomeView<'a>,
    callbacks: HomeCallbacks<Message>,
) -> Element<'a, Message> {
    let loc = home.loc;
    let status = home.status;
    let metrics = home.metrics;
    let dir = loc.dir();
    let align = align_for(dir);
    let state_col = status_color(status.state);

    let state_label = match status.state {
        ConnectionState::Disconnected => loc.t("status.disconnected"),
        ConnectionState::Connecting => loc.t("status.connecting"),
        ConnectionState::Connected | ConnectionState::DataPlaneOperational => {
            loc.t("status.connected")
        }
        ConnectionState::EndpointReachable => loc.t("status.endpoint_reachable"),
        ConnectionState::SessionEstablishing => loc.t("status.session_establishing"),
        ConnectionState::Authenticated => loc.t("status.authenticated"),
        ConnectionState::Reconnecting => loc.t("status.reconnecting"),
        ConnectionState::Disconnecting => loc.t("status.disconnecting"),
        ConnectionState::Error => loc.t("status.error"),
    };

    // The Connect toggle: one glass capsule whose tint springs with the state and
    // whose glass swells while pressed (liquid-rust `interactive`), with a droplet that
    // grows out of it on press and shrinks back into it on release.
    // Desync mode works without a profile, so it can connect like TUN does
    // with one; the core's Desync data plane never asks for a profile.
    let desync_mode = status.mode == ConnectionMode::Desync;
    let can_connect = home.active_profile.is_some() || desync_mode;
    let (connect_label, connect_msg) = match status.state {
        ConnectionState::Connected | ConnectionState::DataPlaneOperational => (
            loc.t("action.disconnect").to_string(),
            Some(callbacks.on_disconnect),
        ),
        ConnectionState::Connecting
        | ConnectionState::EndpointReachable
        | ConnectionState::SessionEstablishing
        | ConnectionState::Authenticated
        | ConnectionState::Reconnecting => (
            loc.t("action.cancel").to_string(),
            Some(callbacks.on_cancel),
        ),
        ConnectionState::Disconnecting => (loc.t("status.disconnecting").to_string(), None),
        ConnectionState::Disconnected | ConnectionState::Error => {
            if can_connect {
                (
                    loc.t("action.connect").to_string(),
                    Some(callbacks.on_connect),
                )
            } else {
                (loc.t("action.connect").to_string(), None)
            }
        }
    };

    let connect_button = button(text(connect_label).size(17))
        .padding([17, 56])
        .style(connect_button_style)
        .on_press_maybe(connect_msg);

    let connect_toggle = Glass::new(connect_button, id::CONNECT)
        .capsule()
        .interactive()
        .material(connect_material(status.state, can_connect))
        .z(3);

    let status_pill = container(text(state_label).size(12).color(state_col))
        .padding([5, 14])
        .style(badge_style(state_col));

    let hero_subtitle = match home.active_profile {
        Some(p) => p.profile_name.as_str(),
        None if desync_mode => loc.t("settings.mode_desync"),
        None => loc.t("home.no_profile"),
    };

    let hero = Glass::new(
        container(
            column![
                status_pill,
                text(hero_subtitle).size(26).color(TEXT_PRIMARY),
                Space::new().height(8),
                connect_toggle,
            ]
            .align_x(Alignment::Center)
            .spacing(8),
        )
        .width(Length::Fill)
        .padding([30, 28])
        .center_x(Length::Fill)
        .style(transparent),
        id::HERO,
    )
    .rounded(30.0)
    .z(0);

    let mode_label = match status.mode {
        ConnectionMode::SystemProxy => loc.t("settings.mode_proxy"),
        ConnectionMode::Tun => loc.t("settings.mode_tun"),
        ConnectionMode::Desync => loc.t("settings.mode_desync"),
    };

    // In Desync mode the core reports transport "desync" while operational and
    // there is no WebRTC session at all, so never label the row with one.
    let (transport_value, transport_color) = if status.transport == TransportMode::Desync {
        (loc.t("settings.mode_desync").to_string(), TEXT_PRIMARY)
    } else if status.active_transport.is_empty() {
        (loc.t("home.unavailable").to_string(), TEXT_MUTED)
    } else {
        (ltr_isolate(&status.active_transport), TEXT_PRIMARY)
    };

    let profile_card = if let Some(p) = home.active_profile {
        let ep = p
            .server_endpoints
            .first()
            .map(|s| ltr_isolate(s))
            .unwrap_or_else(|| loc.t("home.unavailable").to_string());
        Glass::new(
            container(
                column![
                    text(loc.t("home.selected_profile"))
                        .size(12)
                        .color(TEXT_MUTED),
                    text(&p.profile_name).size(19).color(TEXT_PRIMARY),
                    Space::new().height(4),
                    kv_row(loc.t("home.endpoint"), ep, TEXT_PRIMARY),
                    kv_row(
                        loc.t("home.peer_id"),
                        ltr_isolate(&p.peer_identity),
                        TEXT_PRIMARY,
                    ),
                    kv_row(loc.t("home.mode"), mode_label.to_string(), TEXT_PRIMARY),
                    kv_row(loc.t("home.transport"), transport_value, transport_color,),
                ]
                .align_x(align)
                .spacing(8),
            )
            .width(Length::Fill)
            .height(Length::Fill)
            .padding(22)
            .style(transparent),
            id::PROFILE_CARD,
        )
        .rounded(26.0)
        .z(0)
    } else {
        Glass::new(
            container(
                column![
                    text(loc.t("home.selected_profile"))
                        .size(12)
                        .color(TEXT_MUTED),
                    text(if desync_mode {
                        loc.t("home.desync_no_profile")
                    } else {
                        loc.t("home.no_profile")
                    })
                    .size(17)
                    .color(TEXT_PRIMARY),
                    Space::new().height(6),
                    button(text(loc.t("nav.configs")).size(14))
                        .padding([9, 18])
                        .style(secondary_button_style)
                        .on_press(callbacks.on_open_configs),
                ]
                .align_x(align)
                .spacing(8),
            )
            .width(Length::Fill)
            .height(Length::Fill)
            .padding(22)
            .style(transparent),
            id::PROFILE_CARD,
        )
        .rounded(26.0)
        .z(0)
    };

    // Ping / RTT row: a real ping result wins over the polled metrics value.
    let (ping_value, ping_color) = if home.ping.pending {
        (loc.t("home.pinging").to_string(), STATUS_WARNING)
    } else {
        match &home.ping.outcome {
            Some(PingOutcome::Success { rtt_ms, .. }) => {
                (ltr_isolate(&format!("{rtt_ms} ms")), TEXT_PRIMARY)
            }
            Some(PingOutcome::Failure { detail }) => (ping_failure_text(loc, detail), STATUS_ERROR),
            None => match metrics.rtt_ms {
                Some(ms) => (ltr_isolate(&format!("{ms} ms")), TEXT_PRIMARY),
                None => (loc.t("home.unavailable").to_string(), TEXT_MUTED),
            },
        }
    };

    let ping_note: Option<(String, Color)> = if home.ping.pending {
        None
    } else {
        match &home.ping.outcome {
            Some(PingOutcome::Success { target, via, .. }) if !target.is_empty() => {
                let mut note = ltr_isolate(target);
                if !via.is_empty() {
                    note = format!("{note} · {} {}", loc.t("home.ping_via"), ltr_isolate(via));
                }
                Some((note, TEXT_MUTED))
            }
            Some(PingOutcome::Failure { detail }) => Some((
                format!(
                    "{}: {}",
                    loc.t("home.ping_failed"),
                    ping_failure_text(loc, detail)
                ),
                STATUS_ERROR,
            )),
            _ => None,
        }
    };

    let ping_button: Element<'a, Message> = if home.ping.pending {
        button(text(loc.t("home.pinging")).size(14))
            .padding([9, 18])
            .style(secondary_button_style)
            ._boxed()
    } else {
        button(text(loc.t("action.ping")).size(14))
            .padding([9, 18])
            .style(secondary_button_style)
            .on_press(callbacks.on_ping)
            ._boxed()
    };

    let dl_str = ltr_isolate(&format!("{} KB/s", metrics.download_bps / 1024));
    let ul_str = ltr_isolate(&format!("{} KB/s", metrics.upload_bps / 1024));
    let dur_str = ltr_isolate(&format!("{} s", metrics.session_duration_secs));

    let mut metrics_column = column![
        text(loc.t("home.metrics")).size(12).color(TEXT_MUTED),
        Space::new().height(4),
        kv_row(loc.t("home.ping"), ping_value, ping_color),
    ]
    .align_x(align)
    .spacing(8);
    if let Some((note, color)) = ping_note {
        metrics_column = metrics_column.push(text(note).size(11).color(color)._boxed());
    }
    metrics_column = metrics_column.push(
        column![
            kv_row(loc.t("home.download"), dl_str, TEXT_PRIMARY),
            kv_row(loc.t("home.upload"), ul_str, TEXT_PRIMARY),
            kv_row(loc.t("home.duration"), dur_str, TEXT_PRIMARY),
        ]
        .spacing(8)
        ._boxed(),
    );
    metrics_column = metrics_column
        .push(Space::new().height(6)._boxed())
        .push(ping_button);

    let metrics_card = Glass::new(
        container(metrics_column)
            .width(Length::Fill)
            .height(Length::Fill)
            .padding(22)
            .style(transparent),
        id::METRICS_CARD,
    )
    .rounded(26.0)
    .z(0);

    // EqualHeightRow stretches both cards to the same height so their glass bottoms line up.
    let details_row = EqualHeightRow::new(profile_card, metrics_card).spacing(16.0);

    let mut content = column![hero].spacing(16).width(Length::Fill);

    // Surface the exact TUN fallback cause right on Home: the tunnel is up, but
    // through the system proxy because the UPN adapter could not be created.
    if !status.fallback_reason.is_empty() {
        content = content.push(
            Glass::new(
                container(
                    column![
                        text(loc.t("home.tun_fallback_title"))
                            .size(14)
                            .color(STATUS_WARNING),
                        text(loc.t("home.tun_fallback_note"))
                            .size(12)
                            .color(TEXT_MUTED),
                        text(ltr_isolate(&status.fallback_reason))
                            .size(12)
                            .color(TEXT_PRIMARY),
                    ]
                    .align_x(align)
                    .spacing(4),
                )
                .padding([14, 18])
                .width(Length::Fill)
                .style(transparent),
                id::BANNER,
            )
            .rounded(20.0)
            .material(GlassMaterial::tint(0xFBBF24, 0.22))
            .z(0)
            ._boxed(),
        );
    }

    if !status.last_error.is_empty() {
        content = content.push(
            Glass::new(
                container(text(&status.last_error).size(14).color(STATUS_ERROR))
                    .padding(16)
                    .width(Length::Fill)
                    .style(transparent),
                id::ERROR_CARD,
            )
            .rounded(20.0)
            .material(GlassMaterial::tint(0xF87171, 0.24))
            .z(0)
            ._boxed(),
        );
    }

    content = content.push(details_row.into());

    content._boxed()
}
