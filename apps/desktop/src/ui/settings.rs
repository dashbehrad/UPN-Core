use iced::advanced::Widget as _;
use iced::widget::{button, checkbox, column, container, row, scrollable, text, text_input, Space};
use iced::{Alignment, Element, Length};
use serde::{Deserialize, Serialize};
use upn_shared::{
    ConnectionMode, DesyncSettings, Localizer, StatsSnapshot, StatusSnapshot, DESYNC_MODES,
    DESYNC_SPLIT_MODES,
};

use crate::theme::{
    align_for, badge_style, input_style, primary_button_style, row_style, secondary_button_style,
    transparent, STATUS_CONNECTED, STATUS_ERROR, STATUS_WARNING, TEXT_MUTED, TEXT_PRIMARY,
};
use crate::ui::glass::{id, Glass};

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

/// Result of the last Desync "Test" run, as shown in the Desync card.
#[derive(Debug, Clone)]
pub enum DesyncTestOutcome {
    /// The TLS handshake through the Desync dialer completed.
    Success { rtt_ms: i64, detail: String },
    /// `ok: false` from the core, or the IPC call itself failed.
    Failure { detail: String },
}

/// Feedback of the Desync "Save" button, shown next to it.
#[derive(Debug, Clone)]
pub enum DesyncFeedback {
    Saved,
    Error(String),
}

pub struct SettingsView<'a> {
    pub loc: Localizer,
    pub current_mode: ConnectionMode,
    pub status: &'a StatusSnapshot,
    pub stats: &'a StatsSnapshot,
    /// Pinned DTLS fingerprint of the active `upn://v2` profile (empty when disconnected).
    pub dtls_fingerprint: &'a str,
    pub split_mode: &'a str,
    pub split_selected_input: &'a str,
    /// DTLS ClientHello mimicry profile: "auto", "chrome", "firefox" or "off".
    pub clienthello: &'a str,
    /// Desync (DPI bypass) configuration, as loaded from `get_desync` and
    /// edited in the Desync card.
    pub desync: &'a DesyncSettings,
    /// Raw text of the TTL input, so a half-typed or invalid value is kept
    /// while the user edits it and validated on Save.
    pub desync_ttl_input: &'a str,
    /// A `set_desync` call is in flight.
    pub desync_saving: bool,
    /// A `test_desync` call is in flight.
    pub desync_testing: bool,
    /// The connection is active or starting, so Test is disabled: `test_desync`
    /// dials through an unprotected socket outside the tunnel.
    pub desync_test_blocked: bool,
    /// Outcome of the last Desync test.
    pub desync_test: Option<&'a DesyncTestOutcome>,
    /// Feedback of the last Desync save.
    pub desync_feedback: Option<&'a DesyncFeedback>,
    pub prefs: &'a AppPreferences,
    pub feedback: Option<&'a str>,
}

pub struct SettingsCallbacks<'a, Message> {
    pub on_select_mode: Box<dyn Fn(ConnectionMode) -> Message + 'a>,
    pub on_select_split_mode: Box<dyn Fn(String) -> Message + 'a>,
    pub on_split_input: Box<dyn Fn(String) -> Message + 'a>,
    pub on_save_split: Message,
    pub on_toggle_tray: Box<dyn Fn(bool) -> Message + 'a>,
    pub on_toggle_reconnect: Box<dyn Fn(bool) -> Message + 'a>,
    pub on_select_clienthello: Box<dyn Fn(String) -> Message + 'a>,
    pub on_desync_mode: Box<dyn Fn(String) -> Message + 'a>,
    pub on_desync_split_mode: Box<dyn Fn(String) -> Message + 'a>,
    pub on_desync_fake_sni: Box<dyn Fn(String) -> Message + 'a>,
    pub on_desync_ttl: Box<dyn Fn(String) -> Message + 'a>,
    pub on_desync_dns: Box<dyn Fn(String) -> Message + 'a>,
    pub on_desync_test: Message,
    pub on_desync_save: Message,
}

fn kv_row<'a, Message: 'a>(label: &'a str, value: String) -> Element<'a, Message> {
    row![
        text(label).size(13).color(TEXT_MUTED),
        Space::new().width(Length::Fill),
        text(value).size(13).color(TEXT_PRIMARY),
    ]
    .align_y(Alignment::Center)
    ._boxed()
}

fn rtt_str(ms: f64) -> String {
    if ms <= 0.0 {
        "—".to_string()
    } else if ms < 10.0 {
        format!("{ms:.2} ms")
    } else {
        format!("{ms:.0} ms")
    }
}

fn session_rows<'a, Message: 'a>(
    loc: Localizer,
    status: &StatusSnapshot,
    stats: &StatsSnapshot,
) -> Vec<Element<'a, Message>> {
    let mut rows: Vec<Element<'a, Message>> = Vec::new();
    let state = format!("{:?}", status.state);
    rows.push(kv_row(loc.t("settings.session_state"), state));
    if !status.stage.is_empty() {
        rows.push(kv_row(
            loc.t("settings.session_stage"),
            status.stage.clone(),
        ));
    }
    let mut transport = status.transport.as_str().to_string();
    // Desync mode reports transport and active transport "desync"; show it once.
    if !status.active_transport.is_empty() && status.active_transport != transport {
        transport = format!("{transport} → {}", status.active_transport);
    }
    rows.push(kv_row(loc.t("settings.session_transport"), transport));
    if !status.fallback_reason.is_empty() {
        rows.push(kv_row(
            loc.t("settings.session_fallback"),
            status.fallback_reason.clone(),
        ));
    }
    if !status.endpoint.is_empty() {
        rows.push(kv_row(
            loc.t("settings.session_endpoint"),
            status.endpoint.clone(),
        ));
    }
    let vpn_ip = if !stats.vpn_ip.is_empty() {
        stats.vpn_ip.clone()
    } else {
        "—".to_string()
    };
    rows.push(kv_row(loc.t("settings.session_vpn_ip"), vpn_ip));
    if let Some(s) = stats.session.as_ref() {
        rows.push(kv_row(
            loc.t("settings.session_tun"),
            format!("{} / {}", s.tun_tx_frames, s.tun_rx_frames),
        ));
        rows.push(kv_row(
            loc.t("settings.session_tun_dropped"),
            s.tun_tx_dropped.to_string(),
        ));
        rows.push(kv_row(
            loc.t("settings.session_streams"),
            format!("{} / {}", s.streams_opened, s.streams_failed),
        ));
        rows.push(kv_row(
            loc.t("settings.session_stream_bytes"),
            format!("{} / {}", s.stream_bytes_up, s.stream_bytes_down),
        ));
        rows.push(kv_row(
            loc.t("settings.session_dns"),
            format!("{} / {}", s.dns_queries, s.dns_failures),
        ));
        rows.push(kv_row(
            loc.t("settings.session_probes"),
            format!("{} / {}", s.probes_ok, s.probes_sent),
        ));
        rows.push(kv_row(
            loc.t("settings.session_ctrl_rtt"),
            rtt_str(s.last_ctrl_rtt_ms),
        ));
        let probe_rtt = stats.last_probe_rtt_ms.unwrap_or(s.last_probe_rtt_ms);
        rows.push(kv_row(
            loc.t("settings.session_probe_rtt"),
            rtt_str(probe_rtt),
        ));
        rows.push(kv_row(
            loc.t("settings.session_reconnects"),
            s.reconnects.to_string(),
        ));
    } else {
        rows.push(
            text(loc.t("settings.session_none"))
                .size(12)
                .color(TEXT_MUTED)
                ._boxed(),
        );
    }
    rows
}

pub fn view<'a, Message: Clone + 'a>(
    settings: SettingsView<'a>,
    callbacks: SettingsCallbacks<'a, Message>,
) -> Element<'a, Message> {
    let align = align_for(settings.loc.dir());
    let mode_choice = |mode: ConnectionMode, key: &'a str| {
        button(text(settings.loc.t(key)).size(14))
            .padding([9, 18])
            .style(if settings.current_mode == mode {
                primary_button_style
            } else {
                secondary_button_style
            })
            .on_press((callbacks.on_select_mode)(mode))
    };
    let mode_note: Element<'a, Message> = match settings.current_mode {
        ConnectionMode::SystemProxy => text(settings.loc.t("settings.mode_proxy_note"))
            .size(12)
            .color(STATUS_WARNING)
            ._boxed(),
        ConnectionMode::Desync => text(settings.loc.t("settings.mode_desync_note"))
            .size(12)
            .color(TEXT_MUTED)
            ._boxed(),
        ConnectionMode::Tun => text("").size(12)._boxed(),
    };
    let mode_card = container(
        column![
            text(settings.loc.t("settings.mode"))
                .size(16)
                .color(TEXT_PRIMARY),
            row![
                mode_choice(ConnectionMode::SystemProxy, "settings.mode_proxy"),
                mode_choice(ConnectionMode::Tun, "settings.mode_tun"),
                mode_choice(ConnectionMode::Desync, "settings.mode_desync"),
            ]
            .spacing(10),
            mode_note,
            text(settings.loc.t("settings.mode_transport_note"))
                .size(12)
                .color(TEXT_MUTED),
        ]
        .align_x(align)
        .spacing(8),
    )
    .padding(16)
    .width(Length::Fill)
    .style(row_style);

    let mut session_column = column![text(settings.loc.t("settings.session"))
        .size(16)
        .color(TEXT_PRIMARY),]
    .align_x(align)
    .spacing(8);
    for row in session_rows(settings.loc, settings.status, settings.stats) {
        session_column = session_column.push(row);
    }
    if !settings.dtls_fingerprint.is_empty() {
        session_column = session_column
            .push(
                text(settings.loc.t("settings.session_dtls"))
                    .size(13)
                    .color(TEXT_MUTED)
                    ._boxed(),
            )
            .push(
                text(settings.dtls_fingerprint)
                    .size(12)
                    .color(TEXT_PRIMARY)
                    ._boxed(),
            );
    }
    let session_card = container(session_column)
        .padding(16)
        .width(Length::Fill)
        .style(row_style);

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
        ._boxed()
    } else {
        text("").size(1)._boxed()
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
    ].align_x(align).spacing(8)).padding(16).width(Length::Fill).style(row_style);

    let clienthello_choice = |value: &'a str, key: &'a str| {
        button(text(settings.loc.t(key)).size(14))
            .padding([9, 18])
            .style(if settings.clienthello == value {
                primary_button_style
            } else {
                secondary_button_style
            })
            .on_press((callbacks.on_select_clienthello)(value.to_string()))
    };
    let clienthello_card = container(
        column![
            text(settings.loc.t("settings.clienthello"))
                .size(16)
                .color(TEXT_PRIMARY),
            row![
                clienthello_choice("auto", "settings.clienthello_auto"),
                clienthello_choice("chrome", "settings.clienthello_chrome"),
                clienthello_choice("firefox", "settings.clienthello_firefox"),
                clienthello_choice("off", "settings.clienthello_off"),
            ]
            .spacing(10),
            text(settings.loc.t("settings.clienthello_note"))
                .size(12)
                .color(TEXT_MUTED),
        ]
        .align_x(align)
        .spacing(8),
    )
    .padding(16)
    .width(Length::Fill)
    .style(row_style);

    // Desync (DPI bypass) card: strategy, split point, fake SNI, TTL and TUN
    // DNS, with Test and Save. Every control is disabled while a call is in
    // flight, and the buttons say so.
    let desync_busy = settings.desync_saving || settings.desync_testing;
    let desync_mode_choice = |value: &'a str, key: &'a str| {
        button(text(settings.loc.t(key)).size(14))
            .padding([9, 18])
            .style(if settings.desync.mode == value {
                primary_button_style
            } else {
                secondary_button_style
            })
            .on_press_maybe(if desync_busy {
                None
            } else {
                Some((callbacks.on_desync_mode)(value.to_string()))
            })
    };
    let mut desync_mode_row = row![].spacing(10);
    for (value, key) in DESYNC_MODES.iter().zip([
        "settings.desync_mode_auto",
        "settings.desync_mode_split",
        "settings.desync_mode_disorder",
        "settings.desync_mode_fake",
        "settings.desync_mode_off",
    ]) {
        desync_mode_row = desync_mode_row.push(desync_mode_choice(value, key));
    }
    let desync_split_choice = |value: &'a str, key: &'a str| {
        button(text(settings.loc.t(key)).size(14))
            .padding([9, 18])
            .style(if settings.desync.split_mode == value {
                primary_button_style
            } else {
                secondary_button_style
            })
            .on_press_maybe(if desync_busy {
                None
            } else {
                Some((callbacks.on_desync_split_mode)(value.to_string()))
            })
    };
    let mut desync_split_row = row![].spacing(10);
    for (value, key) in DESYNC_SPLIT_MODES.iter().zip([
        "settings.desync_split_sni",
        "settings.desync_split_random",
        "settings.desync_split_first_byte",
        "settings.desync_split_none",
    ]) {
        desync_split_row = desync_split_row.push(desync_split_choice(value, key));
    }
    // The core also accepts "chunk" and "chunk:N"; a stored value outside the
    // presets is kept as-is on Save and shown here so it is not silently lost.
    let desync_split_note: Element<'a, Message> =
        if DESYNC_SPLIT_MODES.contains(&settings.desync.split_mode.as_str()) {
            text("").size(1)._boxed()
        } else {
            text(format!(
                "{} {}",
                settings.loc.t("settings.desync_split_current"),
                settings.desync.split_mode
            ))
            .size(12)
            .color(STATUS_WARNING)
            ._boxed()
        };
    let fake_sni_input = text_input(
        settings.loc.t("settings.desync_fake_sni_placeholder"),
        &settings.desync.fake_sni,
    )
    .on_input(callbacks.on_desync_fake_sni)
    .style(input_style)
    .padding(10);
    let ttl_input = text_input(
        settings.loc.t("settings.desync_ttl_placeholder"),
        settings.desync_ttl_input,
    )
    .on_input(callbacks.on_desync_ttl)
    .style(input_style)
    .padding(10);
    let dns_input = text_input(
        settings.loc.t("settings.desync_dns_placeholder"),
        &settings.desync.dns,
    )
    .on_input(callbacks.on_desync_dns)
    .style(input_style)
    .padding(10);
    let test_label = if settings.desync_testing {
        settings.loc.t("settings.desync_testing")
    } else {
        settings.loc.t("settings.desync_test")
    };
    let desync_test_button = button(text(test_label).size(14))
        .padding([9, 18])
        .style(secondary_button_style)
        .on_press_maybe(if desync_busy || settings.desync_test_blocked {
            None
        } else {
            Some(callbacks.on_desync_test)
        });
    let save_label = if settings.desync_saving {
        settings.loc.t("settings.desync_saving")
    } else {
        settings.loc.t("action.save")
    };
    let desync_save_button = button(text(save_label).size(14))
        .padding([9, 18])
        .style(primary_button_style)
        .on_press_maybe(if desync_busy {
            None
        } else {
            Some(callbacks.on_desync_save)
        });
    let mut desync_lines: Vec<Element<'a, Message>> = Vec::new();
    if settings.desync_test_blocked && !settings.desync_testing {
        desync_lines.push(
            text(settings.loc.t("settings.desync_test_blocked"))
                .size(12)
                .color(STATUS_WARNING)
                ._boxed(),
        );
    }
    if !settings.desync_testing {
        match settings.desync_test {
            Some(DesyncTestOutcome::Success { rtt_ms, detail }) => {
                let mut line = format!(
                    "{} · {} ms",
                    settings.loc.t("settings.desync_test_ok"),
                    rtt_ms
                );
                if !detail.is_empty() {
                    line = format!("{line} · {detail}");
                }
                desync_lines.push(text(line).size(13).color(STATUS_CONNECTED)._boxed());
            }
            Some(DesyncTestOutcome::Failure { detail }) => {
                desync_lines.push(
                    text(format!(
                        "{}: {}",
                        settings.loc.t("settings.desync_test_failed"),
                        detail
                    ))
                    .size(13)
                    .color(STATUS_ERROR)
                    ._boxed(),
                );
            }
            None => {}
        }
    }
    match settings.desync_feedback {
        Some(DesyncFeedback::Saved) => {
            desync_lines.push(
                text(settings.loc.t("settings.desync_saved"))
                    .size(13)
                    .color(STATUS_CONNECTED)
                    ._boxed(),
            );
        }
        Some(DesyncFeedback::Error(err)) => {
            desync_lines.push(text(err).size(13).color(STATUS_ERROR)._boxed());
        }
        None => {}
    }
    let desync_card = container(
        column![
            text(settings.loc.t("settings.desync"))
                .size(16)
                .color(TEXT_PRIMARY),
            text(settings.loc.t("settings.desync_note"))
                .size(12)
                .color(TEXT_MUTED),
            text(settings.loc.t("settings.desync_strategy"))
                .size(13)
                .color(TEXT_MUTED),
            desync_mode_row,
            text(settings.loc.t("settings.desync_strategy_note"))
                .size(12)
                .color(TEXT_MUTED),
            text(settings.loc.t("settings.desync_split_mode"))
                .size(13)
                .color(TEXT_MUTED),
            desync_split_row,
            desync_split_note,
            text(settings.loc.t("settings.desync_split_note"))
                .size(12)
                .color(TEXT_MUTED),
            text(settings.loc.t("settings.desync_fake_sni"))
                .size(13)
                .color(TEXT_MUTED),
            fake_sni_input,
            text(settings.loc.t("settings.desync_fake_sni_note"))
                .size(12)
                .color(TEXT_MUTED),
            row![
                column![
                    text(settings.loc.t("settings.desync_ttl"))
                        .size(13)
                        .color(TEXT_MUTED),
                    ttl_input,
                ]
                .spacing(6)
                .width(Length::Fixed(140.0)),
                column![
                    text(settings.loc.t("settings.desync_dns"))
                        .size(13)
                        .color(TEXT_MUTED),
                    dns_input,
                ]
                .spacing(6)
                .width(Length::Fill),
            ]
            .spacing(16)
            .align_y(Alignment::Start),
            text(settings.loc.t("settings.desync_ttl_note"))
                .size(12)
                .color(TEXT_MUTED),
            text(settings.loc.t("settings.desync_dns_note"))
                .size(12)
                .color(TEXT_MUTED),
            row![desync_test_button, desync_save_button].spacing(10),
            column(desync_lines).spacing(6).align_x(align),
        ]
        .align_x(align)
        .spacing(8),
    )
    .padding(16)
    .width(Length::Fill)
    .style(row_style);

    let dns_card = container(column![
        text(settings.loc.t("settings.dns")).size(16).color(TEXT_PRIMARY),
        text("DNS settings apply to the Android VPN. Desktop apps use system DNS and the local proxy; the resolver of the Desync TUN adapter is set in the Desync card above.")
            .size(13).color(TEXT_MUTED),
    ].align_x(align).spacing(8)).padding(16).width(Length::Fill).style(row_style);

    let preferences = container(
        column![
            checkbox(settings.prefs.minimize_to_tray)
                .label(settings.loc.t("settings.minimize_tray"))
                .on_toggle(callbacks.on_toggle_tray),
            checkbox(settings.prefs.auto_reconnect)
                .label(settings.loc.t("settings.auto_reconnect"))
                .on_toggle(callbacks.on_toggle_reconnect),
        ]
        .align_x(align)
        .spacing(10),
    )
    .padding(16)
    .width(Length::Fill)
    .style(row_style);

    let mut sections = column![
        text(settings.loc.t("settings.title"))
            .size(22)
            .color(TEXT_PRIMARY),
        mode_card,
        desync_card,
        session_card,
        split_card,
        clienthello_card,
        dns_card,
        preferences,
    ]
    .align_x(align)
    .spacing(12);
    if let Some(msg) = settings.feedback {
        sections = sections.push(
            container(text(msg).size(13).color(STATUS_ERROR))
                .padding(12)
                .width(Length::Fill)
                .style(badge_style(STATUS_ERROR))
                ._boxed(),
        );
    }

    // One fixed glass panel; the sections scroll inside it as translucent rows.
    Glass::new(
        container(scrollable(sections).height(Length::Fill))
            .padding(22)
            .width(Length::Fill)
            .height(Length::Fill)
            .style(transparent),
        id::SETTINGS_PANEL,
    )
    .rounded(26.0)
    .z(0)
    ._boxed()
}
