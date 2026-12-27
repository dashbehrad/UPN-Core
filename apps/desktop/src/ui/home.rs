use iced::widget::{button, column, container, row, text, Space};
use iced::{Alignment, Element, Length};
use upn_shared::{
    ConnectionMode, ConnectionState, Localizer, MetricsSnapshot, ProfileSummary, StatusSnapshot,
};

use crate::theme::{align_for, card_style, ltr_isolate, status_color, TEXT_MUTED, TEXT_PRIMARY};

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

    let state_label = match status.state {
        ConnectionState::Disconnected => loc.t("status.disconnected"),
        ConnectionState::Connecting => loc.t("status.connecting"),
        ConnectionState::Connected => loc.t("status.connected"),
        ConnectionState::Reconnecting => loc.t("status.reconnecting"),
        ConnectionState::Disconnecting => loc.t("status.disconnecting"),
        ConnectionState::Error => loc.t("status.error"),
    };

    let primary_btn = match status.state {
        ConnectionState::Connected => button(text(loc.t("action.disconnect")).size(18))
            .padding([14, 36])
            .on_press(on_disconnect),
        ConnectionState::Connecting | ConnectionState::Reconnecting => {
            button(text(loc.t("action.cancel")).size(18))
                .padding([14, 36])
                .on_press(on_cancel)
        }
        ConnectionState::Disconnecting => button(text(loc.t("status.disconnecting")).size(18)).padding([14, 36]),
        ConnectionState::Disconnected | ConnectionState::Error => {
            let b = button(text(loc.t("action.connect")).size(18)).padding([14, 36]);
            if active_profile.is_some() {
                b.on_press(on_connect)
            } else {
                b
            }
        }
    };

    let hero = container(
        column![
            text(state_label)
                .size(26)
                .color(status_color(status.state)),
            Space::with_height(12),
            primary_btn,
        ]
        .align_x(Alignment::Center)
        .spacing(8),
    )
    .width(Length::Fill)
    .padding(24)
    .center_x(Length::Fill)
    .style(card_style);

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
                text(loc.t("home.selected_profile")).size(14).color(TEXT_MUTED),
                text(&p.profile_name).size(18).color(TEXT_PRIMARY),
                text(format!("{}: {}", loc.t("home.endpoint"), ep)).size(14).color(TEXT_MUTED),
                text(format!("{}: {}", loc.t("home.peer_id"), ltr_isolate(&p.peer_identity)))
                    .size(14)
                    .color(TEXT_MUTED),
                text(format!("{}: {}", loc.t("home.mode"), mode_label))
                    .size(14)
                    .color(TEXT_MUTED),
            ]
            .align_x(align)
            .spacing(6),
        )
    } else {
        container(
            column![
                text(loc.t("home.selected_profile")).size(14).color(TEXT_MUTED),
                text(loc.t("home.no_profile")).size(16).color(TEXT_PRIMARY),
                button(text(loc.t("nav.configs"))).on_press(on_open_configs),
            ]
            .align_x(align)
            .spacing(8),
        )
    }
    .width(Length::FillPortion(1))
    .padding(18)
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
            text(format!("{}: {}", loc.t("home.ping"), ping_str)).size(14),
            text(format!("{}: {}", loc.t("home.download"), dl_str)).size(14),
            text(format!("{}: {}", loc.t("home.upload"), ul_str)).size(14),
            text(format!("{}: {}", loc.t("home.duration"), dur_str)).size(14),
            button(text(loc.t("action.run_diagnostics"))).on_press(on_run_diagnostics),
        ]
        .align_x(align)
        .spacing(6),
    )
    .width(Length::FillPortion(1))
    .padding(18)
    .style(card_style);

    let details_row = row![profile_card, metrics_card].spacing(16).width(Length::Fill);

    let mut content = column![hero, details_row].spacing(16).width(Length::Fill);
    if !status.last_error.is_empty() {
        content = content.push(
            container(text(&status.last_error).size(14).color(crate::theme::STATUS_ERROR))
                .padding(12)
                .width(Length::Fill)
                .style(card_style),
        );
    }

    content.into()
}
