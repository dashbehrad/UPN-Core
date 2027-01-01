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
        "home.desync_no_profile" => "Desync works without a profile",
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
        "settings.mode_desync" => "Desync",
        "settings.mode_proxy_note" => "System Proxy mode only routes applications that honor the system proxy and does not tunnel all UDP traffic.",
        "settings.mode_desync_note" => "Desync bypasses DPI by splitting or disguising the TLS ClientHello. It runs on the UPN TUN adapter and needs no profile.",
        "settings.mode_transport_note" => "UPN tunnels over WebRTC (UDP) only. A upn://v1 profile is no longer supported: reissue a upn://v2 profile from the server and import it again.",
        "settings.desync" => "Desync (DPI Bypass)",
        "settings.desync_note" => "Applies to Desync mode. Changes take effect on the next connection; a running session keeps the settings it started with.",
        "settings.desync_strategy" => "Strategy",
        "settings.desync_mode_auto" => "Auto",
        "settings.desync_mode_split" => "Split",
        "settings.desync_mode_disorder" => "Disorder",
        "settings.desync_mode_fake" => "Fake",
        "settings.desync_mode_off" => "Off",
        "settings.desync_strategy_note" => "Auto sends the fake ClientHello when the platform supports it and falls back to Disorder. On Windows Auto currently runs Disorder. Off sends the ClientHello untouched.",
        "settings.desync_split_mode" => "Split Point",
        "settings.desync_split_sni" => "SNI",
        "settings.desync_split_random" => "Random",
        "settings.desync_split_first_byte" => "First byte",
        "settings.desync_split_none" => "None",
        "settings.desync_split_current" => "Stored split mode:",
        "settings.desync_split_note" => "Where the ClientHello is cut. SNI splits at the server name, Random at a random byte, First byte after the first byte, and None disables splitting.",
        "settings.desync_fake_sni" => "Fake SNI",
        "settings.desync_fake_sni_placeholder" => "www.google.com",
        "settings.desync_fake_sni_note" => "Server name of the fake ClientHello, used by the Auto and Fake strategies.",
        "settings.desync_ttl" => "TTL",
        "settings.desync_ttl_placeholder" => "3",
        "settings.desync_ttl_note" => "1–255. Keep it below the number of hops to the server so the fake packet never arrives.",
        "settings.desync_dns" => "Tunnel DNS",
        "settings.desync_dns_placeholder" => "1.1.1.1",
        "settings.desync_dns_note" => "IPv4 resolver handed to the TUN adapter in Desync mode (default 1.1.1.1; 8.8.8.8 also works).",
        "settings.desync_test" => "Test",
        "settings.desync_testing" => "Testing...",
        "settings.desync_test_ok" => "TLS handshake OK",
        "settings.desync_test_failed" => "Test failed",
        "settings.desync_test_blocked" => "Test is disabled while a connection is active or starting: it uses an unprotected socket. Disconnect first.",
        "settings.desync_saving" => "Saving...",
        "settings.desync_saved" => "Desync settings saved.",
        "settings.desync_ttl_invalid" => "TTL must be a whole number between 1 and 255.",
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
