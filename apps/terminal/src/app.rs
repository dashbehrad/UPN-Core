use upn_shared::{
    ConnectionMode, DiagnosticCheck, DnsState, Language, MetricsSnapshot, ProfileSummary,
    SmartTunSettings, StatsSnapshot, StatusSnapshot,
};

use crate::server_mgmt::{
    is_server_installed, ClientRecord, ServerConfig, CLIENTS_DB_PATH, SERVER_CONFIG_PATH,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiTab {
    Dashboard,
    Configurations,
    Settings,
    Diagnostics,
    About,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputMode {
    Normal,
    ImportUri,
    ImportPassword,
}

pub struct TuiApp {
    pub tab: TuiTab,
    pub lang: Language,
    pub is_server_mode: bool,
    pub status: StatusSnapshot,
    pub stats: StatsSnapshot,
    pub metrics: MetricsSnapshot,
    pub profiles: Vec<ProfileSummary>,
    pub selected_profile_idx: usize,
    pub dns: DnsState,
    /// Smart TUN configuration as reported by `get_smarttun`.
    pub smarttun: SmartTunSettings,
    pub diagnostics: Vec<DiagnosticCheck>,
    pub server_cfg: Option<ServerConfig>,
    pub server_clients: Vec<ClientRecord>,
    pub input_mode: InputMode,
    pub uri_buf: String,
    pub pass_buf: String,
    pub message: Option<String>,
    pub should_quit: bool,
}

impl TuiApp {
    pub fn new() -> Self {
        let server_mode = is_server_installed();
        let server_cfg = if server_mode {
            std::fs::read_to_string(SERVER_CONFIG_PATH)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
        } else {
            None
        };
        let server_clients = if server_mode {
            std::fs::read_to_string(CLIENTS_DB_PATH)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        Self {
            tab: TuiTab::Dashboard,
            lang: Language::EnUs,
            is_server_mode: server_mode,
            status: StatusSnapshot::default(),
            stats: StatsSnapshot::default(),
            metrics: MetricsSnapshot::default(),
            profiles: Vec::new(),
            selected_profile_idx: 0,
            dns: DnsState::default(),
            smarttun: SmartTunSettings::default(),
            diagnostics: Vec::new(),
            server_cfg,
            server_clients,
            input_mode: InputMode::Normal,
            uri_buf: String::new(),
            pass_buf: String::new(),
            message: None,
            should_quit: false,
        }
    }

    pub fn toggle_language(&mut self) {
        self.lang = Language::EnUs;
    }

    pub fn next_mode(&self) -> ConnectionMode {
        match self.status.mode {
            ConnectionMode::SystemProxy => ConnectionMode::Tun,
            ConnectionMode::Tun => ConnectionMode::SmartTun,
            ConnectionMode::SmartTun => ConnectionMode::SystemProxy,
        }
    }
}
