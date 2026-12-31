use iced::widget::{button, column, container, row, text, Space};
use iced::{Alignment, Color, Element, Length};
use upn_shared::{
    ConnectionMode, ConnectionState, Localizer, MetricsSnapshot, ProfileSummary, StatusSnapshot,
};

use crate::theme::{
    align_for, badge_style, card_style, danger_button_style, hero_card_style, ltr_isolate,
    primary_button_style, secondary_button_style, status_color, warning_banner_style, STATUS_ERROR,
    STATUS_WARNING, TEXT_MUTED, TEXT_PRIMARY,
};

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

fn kv_row<'a, Message: 'a>(label: &'a str, value: String, color: Color) -> Element<'a, Message> {
    row![
        text(label).size(13).color(TEXT_MUTED),
        Space::with_width(Length::Fill),
        text(value).size(13).color(color),
    ]
    .align_y(Alignment::Center)
    .into()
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

    let primary_btn = match status.state {
        ConnectionState::Connected | ConnectionState::DataPlaneOperational => {
            button(text(loc.t("action.disconnect")).size(16))
                .padding([13, 38])
                .style(danger_button_style)
                .on_press(callbacks.on_disconnect)
        }
        ConnectionState::Connecting
        | ConnectionState::EndpointReachable
        | ConnectionState::SessionEstablishing
        | ConnectionState::Authenticated
        | ConnectionState::Reconnecting => button(text(loc.t("action.cancel")).size(16))
            .padding([13, 38])
            .style(secondary_button_style)
            .on_press(callbacks.on_cancel),
        ConnectionState::Disconnecting => button(text(loc.t("status.disconnecting")).size(16))
            .padding([13, 38])
            .style(secondary_button_style),
        ConnectionState::Disconnected | ConnectionState::Error => {
            let b = button(text(loc.t("action.connect")).size(16))
                .padding([13, 38])
                .style(primary_button_style);
            if home.active_profile.is_some() {
                b.on_press(callbacks.on_connect)
            } else {
                b
            }
        }
    };

    let status_pill = container(text(state_label).size(13).color(state_col))
        .padding([5, 14])
        .style(badge_style(state_col));

    let hero_subtitle = home
        .active_profile
        .map(|p| p.profile_name.as_str())
        .unwrap_or_else(|| loc.t("home.no_profile"));

    let hero = container(
        column![
            status_pill,
            text(hero_subtitle).size(22).color(TEXT_PRIMARY),
            Space::with_height(6),
            primary_btn,
        ]
        .align_x(Alignment::Center)
        .spacing(10),
    )
    .width(Length::Fill)
    .padding(28)
    .center_x(Length::Fill)
    .style(hero_card_style(status.state));

    let mode_label = match status.mode {
        ConnectionMode::SystemProxy => loc.t("settings.mode_proxy"),
        ConnectionMode::Tun => loc.t("settings.mode_tun"),
    };

    let profile_card = if let Some(p) = home.active_profile {
        let ep = p
            .server_endpoints
            .first()
            .map(|s| ltr_isolate(s))
            .unwrap_or_else(|| loc.t("home.unavailable").to_string());
        container(
            column![
                text(loc.t("home.selected_profile"))
                    .size(14)
                    .color(TEXT_MUTED),
                text(&p.profile_name).size(18).color(TEXT_PRIMARY),
                Space::with_height(4),
                kv_row(loc.t("home.endpoint"), ep, TEXT_PRIMARY),
                kv_row(
                    loc.t("home.peer_id"),
                    ltr_isolate(&p.peer_identity),
                    TEXT_PRIMARY,
                ),
                kv_row(loc.t("home.mode"), mode_label.to_string(), TEXT_PRIMARY),
                kv_row(
                    loc.t("home.transport"),
                    if status.active_transport.is_empty() {
                        loc.t("home.unavailable").to_string()
                    } else {
                        ltr_isolate(&status.active_transport)
                    },
                    if status.active_transport.is_empty() {
                        TEXT_MUTED
                    } else {
                        TEXT_PRIMARY
                    },
                ),
            ]
            .align_x(align)
            .spacing(8),
        )
    } else {
        container(
            column![
                text(loc.t("home.selected_profile"))
                    .size(14)
                    .color(TEXT_MUTED),
                text(loc.t("home.no_profile")).size(16).color(TEXT_PRIMARY),
                Space::with_height(6),
                button(text(loc.t("nav.configs")).size(14))
                    .padding([9, 18])
                    .style(secondary_button_style)
                    .on_press(callbacks.on_open_configs),
            ]
            .align_x(align)
            .spacing(8),
        )
    }
    .width(Length::FillPortion(1))
    .padding(20)
    .style(card_style);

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
            .into()
    } else {
        button(text(loc.t("action.ping")).size(14))
            .padding([9, 18])
            .style(secondary_button_style)
            .on_press(callbacks.on_ping)
            .into()
    };

    let dl_str = ltr_isolate(&format!("{} KB/s", metrics.download_bps / 1024));
    let ul_str = ltr_isolate(&format!("{} KB/s", metrics.upload_bps / 1024));
    let dur_str = ltr_isolate(&format!("{} s", metrics.session_duration_secs));

    let mut metrics_column = column![
        text(loc.t("home.metrics")).size(14).color(TEXT_MUTED),
        Space::with_height(4),
        kv_row(loc.t("home.ping"), ping_value, ping_color),
    ]
    .align_x(align)
    .spacing(8);
    if let Some((note, color)) = ping_note {
        metrics_column = metrics_column.push(text(note).size(11).color(color));
    }
    metrics_column = metrics_column.push(
        column![
            kv_row(loc.t("home.download"), dl_str, TEXT_PRIMARY),
            kv_row(loc.t("home.upload"), ul_str, TEXT_PRIMARY),
            kv_row(loc.t("home.duration"), dur_str, TEXT_PRIMARY),
        ]
        .spacing(8),
    );
    metrics_column = metrics_column.push(Space::with_height(6)).push(ping_button);

    let metrics_card = container(metrics_column)
        .width(Length::FillPortion(1))
        .padding(20)
        .style(card_style);

    let details_row = row![profile_card, metrics_card]
        .spacing(16)
        .width(Length::Fill);

    let mut content = column![hero].spacing(16).width(Length::Fill);

    // Surface the exact TUN fallback cause right on Home: the tunnel is up, but
    // through the system proxy because the UPN adapter could not be created.
    if !status.fallback_reason.is_empty() {
        content = content.push(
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
            .padding([12, 16])
            .width(Length::Fill)
            .style(warning_banner_style),
        );
    }

    if !status.last_error.is_empty() {
        content = content.push(
            container(text(&status.last_error).size(14).color(STATUS_ERROR))
                .padding(14)
                .width(Length::Fill)
                .style(badge_style(STATUS_ERROR)),
        );
    }

    content = content.push(details_row);

    content.into()
}
