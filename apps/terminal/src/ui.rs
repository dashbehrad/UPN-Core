use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, Paragraph, Tabs},
    Frame,
};
use upn_shared::{ConnectionMode, ConnectionState, Localizer};

use crate::app::{InputMode, TuiApp, TuiTab};

pub fn draw(f: &mut Frame, app: &TuiApp) {
    let loc = Localizer::new(app.lang);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(3),
        ])
        .split(f.area());

    let tab_titles = vec![
        loc.t("nav.home"),
        loc.t("nav.configs"),
        loc.t("nav.settings"),
        loc.t("nav.diagnostics"),
        loc.t("nav.about"),
    ];
    let tab_idx = match app.tab {
        TuiTab::Dashboard => 0,
        TuiTab::Configurations => 1,
        TuiTab::Settings => 2,
        TuiTab::Diagnostics => 3,
        TuiTab::About => 4,
    };

    let tabs = Tabs::new(tab_titles)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(loc.t("app.title")),
        )
        .select(tab_idx)
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    f.render_widget(tabs, chunks[0]);

    match app.tab {
        TuiTab::Dashboard => draw_dashboard(f, chunks[1], app, loc),
        TuiTab::Configurations => draw_configs(f, chunks[1], app, loc),
        TuiTab::Settings => draw_settings(f, chunks[1], app, loc),
        TuiTab::Diagnostics => draw_diagnostics(f, chunks[1], app, loc),
        TuiTab::About => draw_about(f, chunks[1], app, loc),
    }

    let footer_text = if app.input_mode != InputMode::Normal {
        "Enter: Submit | Esc: Cancel"
    } else if let Some(msg) = &app.message {
        msg.as_str()
    } else {
        "C: Connect | D: Disconnect | P: Profiles | S: Settings | L: Lang (fa/en) | I: Import | Q: Quit"
    };
    let footer = Paragraph::new(footer_text).block(Block::default().borders(Borders::ALL));
    f.render_widget(footer, chunks[2]);
}

fn draw_dashboard(f: &mut Frame, area: Rect, app: &TuiApp, loc: Localizer) {
    if app.is_server_mode {
        if let Some(cfg) = &app.server_cfg {
            let lines = vec![
                Line::from(format!("Server Node: {} ({})", cfg.display_name, cfg.role)),
                Line::from(format!("Endpoint: {}", cfg.public_endpoint)),
                Line::from(format!("Transports: {:?}", cfg.transports)),
                Line::from(format!("Registered Clients: {}", app.server_clients.len())),
                Line::from(format!(
                    "VPN Subnet: {} | MTU: {}",
                    cfg.ipv4_subnet, cfg.mtu
                )),
            ];
            let p = Paragraph::new(lines).block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("UPN Server Administration Dashboard"),
            );
            f.render_widget(p, area);
            return;
        }
    }

    let st_color = match app.status.state {
        ConnectionState::Connected => Color::Green,
        ConnectionState::Connecting | ConnectionState::Reconnecting => Color::Yellow,
        ConnectionState::Error => Color::Red,
        _ => Color::Gray,
    };
    let mode_str = match app.status.mode {
        ConnectionMode::SystemProxy => loc.t("settings.mode_proxy"),
        ConnectionMode::Tun => loc.t("settings.mode_tun"),
    };
    let active_name = app
        .profiles
        .iter()
        .find(|p| p.active)
        .map(|p| p.profile_name.as_str())
        .unwrap_or(loc.t("home.no_profile"));

    let ping = app
        .metrics
        .rtt_ms
        .map(|m| format!("{m} ms"))
        .unwrap_or_else(|| loc.t("home.unavailable").to_string());

    let lines = vec![
        Line::from(vec![
            Span::raw("Status: "),
            Span::styled(
                format!("{:?}", app.status.state),
                Style::default().fg(st_color).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(format!(
            "{}: {}",
            loc.t("home.selected_profile"),
            active_name
        )),
        Line::from(format!("{}: {}", loc.t("home.mode"), mode_str)),
        Line::from(format!(
            "{}: {}",
            loc.t("home.transport"),
            app.status.active_transport
        )),
        Line::from(format!("{}: {}", loc.t("home.ping"), ping)),
        Line::from(format!(
            "{}: {} KB/s",
            loc.t("home.download"),
            app.metrics.download_bps / 1024
        )),
        Line::from(format!(
            "{}: {} KB/s",
            loc.t("home.upload"),
            app.metrics.upload_bps / 1024
        )),
        Line::from(format!(
            "{}: {} s",
            loc.t("home.duration"),
            app.metrics.session_duration_secs
        )),
        Line::from(format!(
            "{}: {}",
            loc.t("settings.dns_effective"),
            app.dns.effective.primary_v4
        )),
    ];

    let p = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title(loc.t("nav.home")),
    );
    f.render_widget(p, area);
}

fn draw_configs(f: &mut Frame, area: Rect, app: &TuiApp, loc: Localizer) {
    if app.input_mode == InputMode::ImportUri {
        let p = Paragraph::new(format!("upn://v1/... > {}", app.uri_buf)).block(
            Block::default()
                .borders(Borders::ALL)
                .title(loc.t("action.import")),
        );
        f.render_widget(p, area);
        return;
    }
    if app.input_mode == InputMode::ImportPassword {
        let masked = "*".repeat(app.pass_buf.len());
        let p = Paragraph::new(format!("{}: {}", loc.t("configs.password_prompt"), masked)).block(
            Block::default()
                .borders(Borders::ALL)
                .title(loc.t("action.import")),
        );
        f.render_widget(p, area);
        return;
    }

    let items: Vec<ListItem> = app
        .profiles
        .iter()
        .enumerate()
        .map(|(idx, p)| {
            let marker = if p.active { "*" } else { " " };
            let cursor = if idx == app.selected_profile_idx {
                ">"
            } else {
                " "
            };
            ListItem::new(format!(
                "{cursor} [{marker}] {} | {} | sha256:{}",
                p.profile_name,
                p.server_endpoints.first().cloned().unwrap_or_default(),
                p.fingerprint_sha256.chars().take(12).collect::<String>()
            ))
        })
        .collect();

    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .title(loc.t("configs.title")),
    );
    f.render_widget(list, area);
}

fn draw_settings(f: &mut Frame, area: Rect, app: &TuiApp, loc: Localizer) {
    let lines = vec![
        Line::from(format!(
            "{}: {}",
            loc.t("settings.language"),
            app.lang.display_name()
        )),
        Line::from(format!("{}: {:?}", loc.t("settings.mode"), app.status.mode)),
        Line::from(format!(
            "{}: {} / {}",
            loc.t("settings.dns_effective"),
            app.dns.effective.primary_v4,
            app.dns.effective.secondary_v4
        )),
        Line::from("Press M to switch mode (System Proxy / TUN)."),
    ];
    let p = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title(loc.t("settings.title")),
    );
    f.render_widget(p, area);
}

fn draw_diagnostics(f: &mut Frame, area: Rect, app: &TuiApp, loc: Localizer) {
    let items: Vec<ListItem> = app
        .diagnostics
        .iter()
        .map(|d| {
            let badge = if d.passed { "PASS" } else { "FAIL" };
            ListItem::new(format!(
                "[{badge}] {} — {} ({} ms)",
                d.name, d.detail, d.latency_ms
            ))
        })
        .collect();
    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .title(loc.t("nav.diagnostics")),
    );
    f.render_widget(list, area);
}

fn draw_about(f: &mut Frame, area: Rect, _app: &TuiApp, loc: Localizer) {
    let p = Paragraph::new("UPN — Ultimate Private Network\nRust Terminal UI + Go VPN Core\nProtocol v1 (Argon2id + XChaCha20-Poly1305)")
        .block(Block::default().borders(Borders::ALL).title(loc.t("nav.about")));
    f.render_widget(p, area);
}
