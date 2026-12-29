use iced::widget::{button, column, container, row, text, Space};
use iced::{Alignment, Element, Length};
use upn_shared::{
    ConnectionMode, ConnectionState, Localizer, MetricsSnapshot, ProfileSummary, StatusSnapshot,
};

use crate::theme::{
    align_for, badge_style, card_style, danger_button_style, hero_card_style, ltr_isolate,
    primary_button_style, secondary_button_style, status_color, STATUS_ERROR, TEXT_MUTED,
    TEXT_PRIMARY,
};

fn kv_row<'a, Message: 'a>(label: &'a str, value: String) -> Element<'a, Message> {
    row![
        text(label).size(13).color(TEXT_MUTED),
        Space::with_width(Length::Fill),
        text(value).size(13).color(TEXT_PRIMARY),
    ]
    .align_y(Alignment::Center)
    .into()
}

#[allow(clippy::too_many_arguments)]
pub fn view<'a, Message: Clone + 'a>(
    loc: Localizer,
    status: &'a StatusSnapshot,
    metrics: &'a MetricsSnapshot,
    active_profile: Option<&'a ProfileSummary>,
    on_connect: Message,
    on_disconnect: Message,
    on_cancel: Message,
    on_open_configs: Message,
    on_run_diagnostics: Message,
) -> Element<'a, Message> {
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
                .on_press(on_disconnect)
        }
        ConnectionState::Connecting
        | ConnectionState::EndpointReachable
        | ConnectionState::SessionEstablishing
        | ConnectionState::Authenticated
        | ConnectionState::Reconnecting => button(text(loc.t("action.cancel")).size(16))
            .padding([13, 38])
            .style(secondary_button_style)
            .on_press(on_cancel),
        ConnectionState::Disconnecting => button(text(loc.t("status.disconnecting")).size(16))
            .padding([13, 38])
            .style(secondary_button_style),
        ConnectionState::Disconnected | ConnectionState::Error => {
            let b = button(text(loc.t("action.connect")).size(16))
                .padding([13, 38])
                .style(primary_button_style);
            if active_profile.is_some() {
                b.on_press(on_connect)
            } else {
                b
            }
        }
    };

    let status_pill = container(text(state_label).size(13).color(state_col))
        .padding([5, 14])
        .style(badge_style(state_col));

    let hero_subtitle = active_profile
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

    let profile_card = if let Some(p) = active_profile {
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
                kv_row(loc.t("home.endpoint"), ep),
                kv_row(loc.t("home.peer_id"), ltr_isolate(&p.peer_identity)),
                kv_row(loc.t("home.mode"), mode_label.to_string()),
                kv_row(
                    loc.t("home.transport"),
                    if status.active_transport.is_empty() {
                        loc.t("home.unavailable").to_string()
                    } else {
                        ltr_isolate(&status.active_transport)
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
                    .on_press(on_open_configs),
            ]
            .align_x(align)
            .spacing(8),
        )
    }
    .width(Length::FillPortion(1))
    .padding(20)
    .style(card_style);

    let ping_str = metrics
        .rtt_ms
        .map(|ms| ltr_isolate(&format!("{ms} ms")))
        .unwrap_or_else(|| loc.t("home.unavailable").to_string());
    let dl_str = ltr_isolate(&format!("{} KB/s", metrics.download_bps / 1024));
    let ul_str = ltr_isolate(&format!("{} KB/s", metrics.upload_bps / 1024));
    let dur_str = ltr_isolate(&format!("{} s", metrics.session_duration_secs));

    let metrics_card = container(
        column![
            text(loc.t("home.metrics")).size(14).color(TEXT_MUTED),
            Space::with_height(4),
            kv_row(loc.t("home.ping"), ping_str),
            kv_row(loc.t("home.download"), dl_str),
            kv_row(loc.t("home.upload"), ul_str),
            kv_row(loc.t("home.duration"), dur_str),
            Space::with_height(6),
            button(text(loc.t("action.run_diagnostics")).size(14))
                .padding([9, 18])
                .style(secondary_button_style)
                .on_press(on_run_diagnostics),
        ]
        .align_x(align)
        .spacing(8),
    )
    .width(Length::FillPortion(1))
    .padding(20)
    .style(card_style);

    let details_row = row![profile_card, metrics_card]
        .spacing(16)
        .width(Length::Fill);

    let mut content = column![hero, details_row].spacing(16).width(Length::Fill);
    if !status.last_error.is_empty() {
        content = content.push(
            container(text(&status.last_error).size(14).color(STATUS_ERROR))
                .padding(14)
                .width(Length::Fill)
                .style(badge_style(STATUS_ERROR)),
        );
    }

    content.into()
}
