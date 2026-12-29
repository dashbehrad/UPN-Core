use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ConnectionState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    /// WebRTC: the UDP endpoint answered and ICE checks passed.
    EndpointReachable,
    /// WebRTC: DTLS/SCTP is up and the client sent AUTH on the ctrl channel.
    SessionEstablishing,
    /// WebRTC: the server accepted AUTH (bound to both DTLS fingerprints).
    Authenticated,
    /// WebRTC: a real in-tunnel probe succeeded, so traffic flows.
    DataPlaneOperational,
    Reconnecting,
    Disconnecting,
    Error,
}

impl ConnectionState {
    /// True when the tunnel is usable: `Connected` for the legacy v1
    /// transports and `DataPlaneOperational` for WebRTC (set only after an
    /// in-tunnel probe succeeded).
    pub fn is_operational(self) -> bool {
        matches!(
            self,
            ConnectionState::Connected | ConnectionState::DataPlaneOperational
        )
    }

    /// True while a connect attempt is still making progress.
    pub fn is_in_progress(self) -> bool {
        matches!(
            self,
            ConnectionState::Connecting
                | ConnectionState::Reconnecting
                | ConnectionState::EndpointReachable
                | ConnectionState::SessionEstablishing
                | ConnectionState::Authenticated
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionMode {
    #[default]
    SystemProxy,
    Tun,
}

/// Upstream transport used by the core to reach the UPN server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    Tcp,
    #[default]
    #[serde(alias = "ws")]
    Wss,
    /// WebRTC Direct data plane, selected automatically by `upn://v2` profiles.
    Webrtc,
}

impl TransportMode {
    /// Wire name used by the Go core (`tcp`, `wss`, `webrtc`).
    pub fn as_str(self) -> &'static str {
        match self {
            TransportMode::Tcp => "tcp",
            TransportMode::Wss => "wss",
            TransportMode::Webrtc => "webrtc",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ClientCredentials {
    pub client_id: String,
    pub public_key: String,
    pub auth_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsConfig {
    pub mode: String, // "auto" | "custom"
    pub primary_v4: String,
    pub secondary_v4: String,
    pub primary_v6: String,
    pub secondary_v6: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsState {
    pub configured: DnsConfig,
    pub effective: DnsConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProfileMetadata {
    pub fingerprint_sha256: String,
    pub issuer: String,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RoutingPolicy {
    pub full_tunnel: bool,
    pub include_cidrs: Vec<String>,
    pub exclude_cidrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VpnAddresses {
    pub ipv4_cidr: String,
    pub ipv6_cidr: String,
}

/// Field order matches Go's `config.CanonicalProfile` exactly for deterministic
/// cross-language canonical JSON serialization and SHA-256 fingerprint calculation.
#[derive(Debug, Clone, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct CanonicalProfile {
    #[zeroize(skip)]
    pub allowed_transports: Vec<String>,
    pub client_credentials: ClientCredentials,
    #[zeroize(skip)]
    pub dns_defaults: DnsConfig,
    #[zeroize(skip)]
    pub exit_node_allowed: bool,
    #[zeroize(skip)]
    pub expires_at: i64,
    #[zeroize(skip)]
    pub issued_at: i64,
    #[zeroize(skip)]
    pub metadata: ProfileMetadata,
    #[zeroize(skip)]
    pub mtu: u16,
    #[zeroize(skip)]
    pub peer_identity: String,
    #[zeroize(skip)]
    pub profile_id: String,
    #[zeroize(skip)]
    pub profile_name: String,
    #[zeroize(skip)]
    pub protocol_version: u32,
    #[zeroize(skip)]
    pub relay_endpoints: Vec<String>,
    #[zeroize(skip)]
    pub routing_policy: RoutingPolicy,
    #[zeroize(skip)]
    pub server_endpoints: Vec<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_pin: String,
    #[zeroize(skip)]
    pub vpn_addresses: VpnAddresses,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSummary {
    pub profile_id: String,
    pub profile_name: String,
    pub server_endpoints: Vec<String>,
    pub peer_identity: String,
    pub allowed_transports: Vec<String>,
    pub exit_node_allowed: bool,
    pub fingerprint_sha256: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub last_connected_at: i64,
    pub active: bool,
    /// 1 for legacy `upn://v1` profiles, 2 for WebRTC `upn://v2` profiles.
    #[serde(default)]
    pub profile_format: u32,
    /// Pinned server DTLS certificate fingerprint of a v2 profile.
    #[serde(default)]
    pub dtls_fingerprint: String,
}

impl ProfileSummary {
    /// True for a WebRTC (`upn://v2`) profile.
    pub fn is_webrtc(&self) -> bool {
        self.profile_format >= 2 || !self.dtls_fingerprint.is_empty()
    }
}

fn default_dpi_vector() -> String {
    "auto".to_string()
}

fn default_split_mode() -> String {
    "all".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StatusSnapshot {
    pub state: ConnectionState,
    /// Machine-readable stage of the current state ("endpoint_reachable",
    /// "session_establishing", "authenticated", "data_plane_operational", ...).
    #[serde(default)]
    pub stage: String,
    pub active_profile_id: String,
    pub mode: ConnectionMode,
    #[serde(default)]
    pub transport: TransportMode,
    #[serde(default = "default_dpi_vector")]
    pub dpi_vector: String,
    #[serde(default = "default_split_mode")]
    pub split_mode: String,
    #[serde(default)]
    pub split_selected: Vec<String>,
    pub active_transport: String,
    pub exit_node: String,
    pub session_started_at: i64,
    pub local_proxy_addr: String,
    pub last_error: String,
    /// True once the active session completed its in-tunnel probe (WebRTC).
    #[serde(default)]
    pub session_verified: bool,
    /// Remote endpoint of the active session, e.g. "203.0.113.5:3478".
    #[serde(default)]
    pub endpoint: String,
}

/// Client-side per-hop counters of the active WebRTC session, mirroring
/// `transportiface.Stats` in the Go core.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SessionStats {
    #[serde(default)]
    pub transport: String,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub vpn_ip: String,
    #[serde(default)]
    pub session_age_ms: i64,
    #[serde(default)]
    pub reconnects: u64,
    #[serde(default)]
    pub tun_tx_frames: u64,
    #[serde(default)]
    pub tun_tx_bytes: u64,
    #[serde(default)]
    pub tun_tx_dropped: u64,
    #[serde(default)]
    pub tun_rx_frames: u64,
    #[serde(default)]
    pub tun_rx_bytes: u64,
    #[serde(default)]
    pub streams_opened: u64,
    #[serde(default)]
    pub streams_failed: u64,
    #[serde(default)]
    pub stream_bytes_up: u64,
    #[serde(default)]
    pub stream_bytes_down: u64,
    #[serde(default)]
    pub dns_queries: u64,
    #[serde(default)]
    pub dns_failures: u64,
    #[serde(default)]
    pub probes_sent: u64,
    #[serde(default)]
    pub probes_ok: u64,
    #[serde(default)]
    pub probes_failed: u64,
    #[serde(default)]
    pub ctrl_pings: u64,
    #[serde(default)]
    pub ctrl_pongs: u64,
    #[serde(default)]
    pub last_ctrl_rtt_ms: f64,
    #[serde(default)]
    pub last_probe_rtt_ms: f64,
}

/// `get_stats` payload: controller session state plus the active session's
/// per-hop counters.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StatsSnapshot {
    #[serde(default)]
    pub state: ConnectionState,
    #[serde(default)]
    pub stage: String,
    #[serde(default)]
    pub transport: String,
    #[serde(default)]
    pub active_transport: String,
    #[serde(default)]
    pub active_profile_id: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub vpn_ip: String,
    #[serde(default)]
    pub reconnects: u64,
    #[serde(default)]
    pub has_resume_token: bool,
    #[serde(default)]
    pub last_probe_rtt_ms: Option<f64>,
    #[serde(default)]
    pub session_started_at: i64,
    #[serde(default)]
    pub proxy_rx_bytes: u64,
    #[serde(default)]
    pub proxy_tx_bytes: u64,
    #[serde(default)]
    pub session: Option<SessionStats>,
}

#[cfg(test)]
mod tests {
    use super::*;

    // Shapes below are copied from real `get_status` / `get_stats` responses of
    // the Go core (M4) so a drift in field names breaks this test.
    #[test]
    fn status_snapshot_deserializes_m4_fields() {
        let raw = r#"{
            "state": "DataPlaneOperational",
            "stage": "data_plane_operational",
            "active_profile_id": "prof-1",
            "mode": "tun",
            "transport": "webrtc",
            "dpi_vector": "auto",
            "split_mode": "all",
            "active_transport": "webrtc_tun",
            "exit_node": "",
            "session_started_at": 1767000000,
            "local_proxy_addr": "127.0.0.1:40000",
            "last_error": "",
            "session_verified": true,
            "endpoint": "203.0.113.5:3478"
        }"#;
        let s: StatusSnapshot = serde_json::from_str(raw).expect("status snapshot");
        assert_eq!(s.state, ConnectionState::DataPlaneOperational);
        assert!(s.state.is_operational());
        assert_eq!(s.stage, "data_plane_operational");
        assert_eq!(s.transport, TransportMode::Webrtc);
        assert_eq!(s.active_transport, "webrtc_tun");
        assert!(s.session_verified);
        assert_eq!(s.endpoint, "203.0.113.5:3478");
    }

    #[test]
    fn legacy_status_without_new_fields_still_decodes() {
        let raw = r#"{
            "state": "Connected",
            "active_profile_id": "p",
            "mode": "system_proxy",
            "transport": "wss",
            "active_transport": "wss",
            "exit_node": "",
            "session_started_at": 0,
            "local_proxy_addr": "127.0.0.1:1080",
            "last_error": ""
        }"#;
        let s: StatusSnapshot = serde_json::from_str(raw).expect("legacy status");
        assert!(s.state.is_operational());
        assert!(!s.session_verified);
        assert!(s.endpoint.is_empty());
        assert!(s.stage.is_empty());
    }

    #[test]
    fn webrtc_states_round_trip_with_go_names() {
        for (name, state) in [
            ("EndpointReachable", ConnectionState::EndpointReachable),
            ("SessionEstablishing", ConnectionState::SessionEstablishing),
            ("Authenticated", ConnectionState::Authenticated),
            (
                "DataPlaneOperational",
                ConnectionState::DataPlaneOperational,
            ),
        ] {
            let json = format!("\"{name}\"");
            let parsed: ConnectionState = serde_json::from_str(&json).expect(name);
            assert_eq!(parsed, state);
            assert_eq!(serde_json::to_string(&state).unwrap(), json);
            assert!(parsed.is_in_progress() || parsed.is_operational());
        }
        assert!(!ConnectionState::Authenticated.is_operational());
        assert!(ConnectionState::Authenticated.is_in_progress());
    }

    #[test]
    fn transport_mode_serializes_to_go_strings() {
        assert_eq!(
            serde_json::to_string(&TransportMode::Webrtc).unwrap(),
            "\"webrtc\""
        );
        assert_eq!(
            serde_json::to_string(&TransportMode::Wss).unwrap(),
            "\"wss\""
        );
        assert_eq!(
            serde_json::to_string(&TransportMode::Tcp).unwrap(),
            "\"tcp\""
        );
        let ws: TransportMode = serde_json::from_str("\"ws\"").unwrap();
        assert_eq!(ws, TransportMode::Wss);
    }

    #[test]
    fn profile_summary_carries_v2_format_and_fingerprint() {
        let raw = r#"{
            "profile_id": "p2",
            "profile_name": "lab v2",
            "server_endpoints": ["203.0.113.5:3478"],
            "peer_identity": "",
            "allowed_transports": ["webrtc-direct"],
            "exit_node_allowed": true,
            "fingerprint_sha256": "abc",
            "issued_at": 1,
            "expires_at": 0,
            "last_connected_at": 0,
            "active": true,
            "profile_format": 2,
            "dtls_fingerprint": "sha-256:AA:BB"
        }"#;
        let p: ProfileSummary = serde_json::from_str(raw).expect("profile summary");
        assert!(p.is_webrtc());
        assert_eq!(p.profile_format, 2);
        assert_eq!(p.dtls_fingerprint, "sha-256:AA:BB");

        let v1 = r#"{"profile_id":"p1","profile_name":"v1","server_endpoints":["h:443"],
            "peer_identity":"x","allowed_transports":["wss"],"exit_node_allowed":false,
            "fingerprint_sha256":"f","issued_at":0,"expires_at":0,"last_connected_at":0,
            "active":false}"#;
        let p1: ProfileSummary = serde_json::from_str(v1).expect("v1 profile summary");
        assert!(!p1.is_webrtc());
        assert_eq!(p1.profile_format, 0);
        assert!(p1.dtls_fingerprint.is_empty());
    }

    #[test]
    fn stats_snapshot_deserializes_session_counters() {
        let raw = r#"{
            "state": "DataPlaneOperational",
            "stage": "data_plane_operational",
            "transport": "webrtc",
            "active_transport": "webrtc_tun",
            "active_profile_id": "prof-1",
            "endpoint": "203.0.113.5:3478",
            "vpn_ip": "10.88.0.2",
            "reconnects": 1,
            "has_resume_token": true,
            "last_probe_rtt_ms": 0.53,
            "session_started_at": 1767000000,
            "proxy_rx_bytes": 67109276,
            "proxy_tx_bytes": 166,
            "session": {
                "transport": "webrtc",
                "session_id": "b699a64c18d25b7f82e81da2",
                "vpn_ip": "10.88.0.2",
                "session_age_ms": 1500,
                "reconnects": 1,
                "tun_tx_frames": 3465,
                "tun_tx_bytes": 180714,
                "tun_tx_dropped": 0,
                "tun_rx_frames": 32027,
                "tun_rx_bytes": 35220010,
                "streams_opened": 0,
                "streams_failed": 0,
                "stream_bytes_up": 0,
                "stream_bytes_down": 0,
                "dns_queries": 0,
                "dns_failures": 0,
                "probes_sent": 1,
                "probes_ok": 1,
                "probes_failed": 0,
                "ctrl_pings": 2,
                "ctrl_pongs": 2,
                "last_ctrl_rtt_ms": 0.4,
                "last_probe_rtt_ms": 0.53
            }
        }"#;
        let st: StatsSnapshot = serde_json::from_str(raw).expect("stats snapshot");
        assert_eq!(st.vpn_ip, "10.88.0.2");
        assert!(st.has_resume_token);
        let sess = st.session.expect("session stats");
        assert_eq!(sess.session_id, "b699a64c18d25b7f82e81da2");
        assert_eq!(sess.tun_tx_frames, 3465);
        assert_eq!(sess.tun_rx_bytes, 35220010);
        assert_eq!(sess.probes_ok, 1);
        assert_eq!(sess.ctrl_pongs, 2);
        // A disconnected core sends no session block at all.
        let idle: StatsSnapshot =
            serde_json::from_str(r#"{"state":"Disconnected","transport":"webrtc"}"#)
                .expect("idle stats");
        assert!(idle.session.is_none());
        assert!(idle.last_probe_rtt_ms.is_none());
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MetricsSnapshot {
    pub rtt_ms: Option<i64>,
    pub download_bps: u64,
    pub upload_bps: u64,
    pub session_duration_secs: i64,
    pub packet_loss_pct: f64,
    pub active_transport: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
    pub latency_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreVersionInfo {
    pub core_version: String,
    pub protocol_version: u32,
    pub go_version: String,
    pub os: String,
    pub arch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModeInfo {
    pub mode: ConnectionMode,
    pub local_proxy_addr: String,
    pub tun_adapter: String,
    pub is_admin: bool,
    pub wintun_available: bool,
}
