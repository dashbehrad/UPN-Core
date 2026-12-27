use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Language {
    #[serde(rename = "en-US")]
    EnUs,
}

impl Default for Language {
    fn default() -> Self {
        Self::EnUs
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextDirection {
    Rtl,
    Ltr,
}

impl Language {
    pub fn direction(self) -> TextDirection {
        match self {
            Language::EnUs => TextDirection::Ltr,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Language::EnUs => "en-US",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Language::EnUs => "English",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Localizer {
    pub lang: Language,
}

impl Localizer {
    pub fn new(lang: Language) -> Self {
        Self { lang }
    }

    pub fn dir(self) -> TextDirection {
        self.lang.direction()
    }

    pub fn t(self, key: &str) -> &'static str {
        match self.lang {
            Language::EnUs => en_us(key),
        }
    }
}

fn en_us(key: &str) -> &'static str {
    match key {
        "app.title" => "UPN — Ultimate Private Network",
        "nav.home" => "Home",
        "nav.configs" => "Configurations",
        "nav.settings" => "Settings",
        "nav.diagnostics" => "Diagnostics",
        "nav.about" => "About",
        "status.disconnected" => "Disconnected",
        "status.connecting" => "Connecting...",
        "status.connected" => "Connected",
        "status.reconnecting" => "Reconnecting...",
        "status.disconnecting" => "Disconnecting...",
        "status.error" => "Connection Error",
        "action.connect" => "Connect",
        "action.disconnect" => "Disconnect",
        "action.cancel" => "Cancel",
        "action.import" => "Import Configuration",
        "action.paste" => "Paste",
        "action.import_file" => "Import .upn File",
        "action.import_clipboard" => "Import from Clipboard",
        "action.export" => "Secure Export",
        "action.copy" => "Copy",
        "action.delete" => "Delete",
        "action.confirm_delete" => "Confirm Profile Deletion",
        "action.select" => "Select",
        "action.save" => "Save",
        "action.run_diagnostics" => "Run Diagnostics",
        "action.check_updates" => "Check for Updates",
        "home.selected_profile" => "Selected Profile",
        "home.no_profile" => "No profile selected",
        "home.endpoint" => "Server Endpoint",
        "home.peer_id" => "Peer ID",
        "home.transport" => "Active Transport",
        "home.mode" => "Connection Mode",
        "home.exit_node" => "Exit Node",
        "home.metrics" => "Network Information",
        "home.ping" => "Ping / RTT",
        "home.download" => "Download Speed",
        "home.upload" => "Upload Speed",
        "home.duration" => "Session Duration",
        "home.packet_loss" => "Packet Loss",
        "home.unavailable" => "Unavailable",
        "configs.title" => "Configurations",
        "configs.search" => "Search profiles...",
        "configs.uri_placeholder" => "Paste upn://v1/... configuration link",
        "configs.password_prompt" => "Configuration Password",
        "configs.fingerprint" => "SHA-256 Fingerprint",
        "configs.active_badge" => "Active",
        "configs.cannot_delete_active" => "Cannot delete the currently active profile",
        "settings.title" => "Settings",
        "settings.dns" => "DNS Configuration",
        "settings.dns_auto" => "Automatic",
        "settings.dns_custom" => "Custom",
        "settings.dns_primary_v4" => "Primary IPv4 DNS",
        "settings.dns_secondary_v4" => "Secondary IPv4 DNS",
        "settings.dns_primary_v6" => "Primary IPv6 DNS",
        "settings.dns_secondary_v6" => "Secondary IPv6 DNS",
        "settings.dns_effective" => "Current Effective DNS",
        "settings.language" => "Application Language",
        "settings.mode" => "Connection Mode",
        "settings.mode_proxy" => "System Proxy",
        "settings.mode_tun" => "TUN Mode",
        "settings.mode_proxy_note" => "System Proxy mode only routes applications that honor the system proxy and does not tunnel all UDP traffic.",
        "settings.startup" => "Launch at Windows Startup",
        "settings.minimize_tray" => "Minimize to Tray",
        "settings.auto_reconnect" => "Automatic Reconnection",
        "settings.start_minimized" => "Start Minimized",
        "settings.kill_switch" => "Kill Switch",
        "error.core_not_running" => "UPN Core is not running",
        "error.core_version_mismatch" => "UPN Core protocol version mismatch",
        "error.permission_denied" => "Permission denied; administrator privileges required",
        "error.tunnel_driver_missing" => "Official Wintun driver is missing",
        "error.tunnel_init_failed" => "Failed to initialize TUN adapter",
        "error.invalid_configuration" => "Invalid configuration",
        "error.decryption_failed" => "Decryption failed; incorrect password or corrupted payload",
        "error.unsupported_version" => "Unsupported configuration version",
        "error.transport_unavailable" => "Transport unavailable",
        "error.server_unreachable" => "Server unreachable",
        "error.port_in_use" => "Port is already in use",
        "error.dns_failed" => "Failed to apply DNS configuration",
        "error.route_failed" => "Failed to configure network routes",
        "error.proxy_failed" => "Failed to configure system proxy",
        "error.ipc_failed" => "Failed to communicate with UPN Core",
        "error.io" => "System or I/O error",
        _ => "Unknown",
    }
}
