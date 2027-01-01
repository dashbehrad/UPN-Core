use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Language {
    #[serde(rename = "en-US")]
    #[default]
    EnUs,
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
        "status.endpoint_reachable" => "Reaching server...",
        "status.session_establishing" => "Establishing session...",
        "status.authenticated" => "Authenticated...",
        "status.data_plane_operational" => "Connected",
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
        "action.ping" => "Ping",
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
        "home.pinging" => "Pinging...",
        "home.ping_not_connected" => "Not connected",
        "home.ping_timeout" => "Ping timed out",
        "home.ping_failed" => "Ping failed",
        "home.ping_via" => "via",
        "home.tun_fallback_title" => "TUN unavailable — using System Proxy",
        "home.tun_fallback_note" => "The UPN adapter could not be created, so traffic is routed through the system proxy instead. Reason:",
        "configs.title" => "Configurations",
        "configs.search" => "Search profiles...",
        "configs.uri_placeholder" => "Paste a upn://v2/... configuration link",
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
        "settings.mode_smarttun" => "Smart TUN",
        "settings.mode_proxy_note" => "System Proxy mode only routes applications that honor the system proxy and does not tunnel all UDP traffic.",
        "settings.mode_smarttun_note" => "Smart TUN is the WebRTC tunnel to your own server with the DTLS handshake fragmented and reshaped to get past DPI. Traffic exits from your server, exactly like TUN.",
        "settings.mode_transport_note" => "UPN tunnels over WebRTC (UDP) only. A upn://v1 profile is no longer supported: reissue a upn://v2 profile from the server and import it again.",
        "settings.smarttun" => "Smart TUN",
        "settings.smarttun_note" => "Applies to Smart TUN mode. Changes take effect on the next connection; a running session keeps the settings it started with.",
        "settings.smarttun_strategy" => "Strategy",
        "settings.smarttun_strategy_auto" => "Auto",
        "settings.smarttun_strategy_split" => "Split",
        "settings.smarttun_strategy_disorder" => "Disorder",
        "settings.smarttun_strategy_fake" => "Fake",
        "settings.smarttun_strategy_junk" => "Junk",
        "settings.smarttun_strategy_off" => "Off",
        "settings.smarttun_strategy_note" => "Auto uses Disorder on Windows and Android and Split elsewhere. Split fragments the DTLS handshake into small records, Disorder also sends the fragments in reverse order, Fake adds a low-TTL fake ClientHello, Junk sends random datagrams first, and Off sends the handshake untouched.",
        "settings.smarttun_handshake_mtu" => "Handshake MTU",
        "settings.smarttun_handshake_mtu_placeholder" => "64",
        "settings.smarttun_handshake_mtu_note" => "32–1200. Handshake messages are fragmented into DTLS records of at most this size; 64 matches the server default.",
        "settings.smarttun_fake_ttl" => "Fake TTL",
        "settings.smarttun_fake_ttl_placeholder" => "4",
        "settings.smarttun_fake_ttl_note" => "1–64. TTL of the fake ClientHello (Fake strategy); keep it below the number of hops to the server.",
        "settings.smarttun_junk_count" => "Junk count",
        "settings.smarttun_junk_count_placeholder" => "0",
        "settings.smarttun_junk_count_note" => "0–16 random datagrams sent before the first handshake datagram (Junk strategy; 0 uses 3).",
        "settings.smarttun_test" => "Test",
        "settings.smarttun_testing" => "Testing...",
        "settings.smarttun_test_ok" => "Smart TUN handshake OK",
        "settings.smarttun_test_failed" => "Test failed",
        "settings.smarttun_test_blocked" => "Test is disabled while a connection is active or starting. Disconnect first.",
        "settings.smarttun_saving" => "Saving...",
        "settings.smarttun_saved" => "Smart TUN settings saved.",
        "settings.smarttun_mtu_invalid" => "Handshake MTU must be a whole number between 32 and 1200.",
        "settings.smarttun_ttl_invalid" => "Fake TTL must be a whole number between 1 and 64.",
        "settings.smarttun_junk_invalid" => "Junk count must be a whole number between 0 and 16.",
        "settings.session" => "Session",
        "settings.session_state" => "State",
        "settings.session_stage" => "Stage",
        "settings.session_transport" => "Transport",
        "settings.session_endpoint" => "Endpoint",
        "settings.session_fallback" => "TUN fallback",
        "settings.session_vpn_ip" => "Tunnel IP",
        "settings.session_dtls" => "Server DTLS fingerprint",
        "settings.session_tun" => "TUN frames tx / rx",
        "settings.session_tun_dropped" => "TUN frames dropped",
        "settings.session_streams" => "Streams opened / failed",
        "settings.session_stream_bytes" => "Stream bytes up / down",
        "settings.session_dns" => "DNS queries / failures",
        "settings.session_probes" => "In-tunnel probes ok / sent",
        "settings.session_ctrl_rtt" => "Control RTT",
        "settings.session_probe_rtt" => "Probe RTT",
        "settings.session_reconnects" => "Reconnects",
        "settings.session_none" => "No active session.",
        "settings.startup" => "Launch at Windows Startup",
        "settings.clienthello" => "DTLS ClientHello Profile",
        "settings.clienthello_auto" => "Auto",
        "settings.clienthello_chrome" => "Chrome",
        "settings.clienthello_firefox" => "Firefox",
        "settings.clienthello_off" => "Off",
        "settings.clienthello_note" => "Controls the DTLS handshake the WebRTC tunnel sends. Auto picks a random captured Chrome or Firefox ClientHello on every connect, Chrome or Firefox keeps one browser family, and Off sends the plain WebRTC hello.",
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
        "error.unsupported_version" => "Old upn://v1 profile: reissue a upn://v2 profile from the server",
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
