use serde::{Deserialize, Serialize};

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
    /// True when the tunnel is usable: `DataPlaneOperational` for WebRTC (set
    /// only after an in-tunnel probe succeeded). `Connected` is kept only so
    /// older status payloads still decode.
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

/// Upstream transport used by the core to reach the UPN server. Since M8
/// WebRTC Direct over UDP is the only transport; the legacy `tcp`/`wss`
/// variants were removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    #[default]
    Webrtc,
}

impl TransportMode {
    /// Wire name used by the Go core.
    pub fn as_str(self) -> &'static str {
        match self {
            TransportMode::Webrtc => "webrtc",
        }
    }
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
    /// Always 2 since M8: `upn://v2` (WebRTC) is the only profile format.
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
    /// Set when TUN mode (the default) could not activate its adapter and the
    /// session came up in System Proxy mode instead; empty otherwise. `mode`
    /// already reports `system_proxy` in that case.
    #[serde(default)]
    pub fallback_reason: String,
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

/// One server endpoint as remembered for the active network
/// (`get_endpoint_memory` / `get_stats.endpoint_memory`): success/failure
/// counts, EMA handshake latency, cooldown state and the order it was tried in.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EndpointCandidateSummary {
    #[serde(default)]
    pub candidate: String,
    #[serde(default)]
    pub ok: i64,
    #[serde(default)]
    pub fail: i64,
    #[serde(default)]
    pub success_rate: f64,
    #[serde(default)]
    pub ema_ms: f64,
    #[serde(default)]
    pub cooling: bool,
    #[serde(default)]
    pub cooldown_ms: i64,
    #[serde(default)]
    pub last_ok: i64,
    #[serde(default)]
    pub order: i32,
}

/// The learned endpoint state of one network (`get_endpoint_memory` and the
/// `endpoint_memory` block of `get_stats`). `lock` is the manual override
/// (empty means automatic ordering).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EndpointMemorySnapshot {
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub last_winner: String,
    #[serde(default)]
    pub lock: String,
    #[serde(default)]
    pub candidates: Vec<EndpointCandidateSummary>,
}

/// `get_clienthello` / `set_clienthello` payload: the active DTLS ClientHello
/// mimicry profile ("auto", "chrome", "firefox" or "off") and the accepted
/// profiles.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClientHelloState {
    #[serde(default)]
    pub clienthello: String,
    #[serde(default)]
    pub profiles: Vec<String>,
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
    /// Per-network endpoint memory of the active network; absent when the
    /// core has nothing learned yet or endpoint memory is disabled.
    #[serde(default)]
    pub endpoint_memory: Option<EndpointMemorySnapshot>,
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

/// `ping` payload: result of the daemon's on-demand round-trip probe on the
/// active session. Mirrors `controller.PingResult` in the Go core; empty
/// `target`/`via`/`detail` are omitted on the wire (`omitempty`), so every
/// field defaults.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PingResult {
    /// True when at least one probe got a pong back.
    #[serde(default)]
    pub ok: bool,
    /// Best round-trip time in milliseconds (0 when `ok` is false).
    #[serde(default)]
    pub rtt_ms: i64,
    /// Remote endpoint that was probed, e.g. "203.0.113.5:3478".
    #[serde(default)]
    pub target: String,
    /// Path the probe took, e.g. "control".
    #[serde(default)]
    pub via: String,
    /// Failure reason ("not connected", "ping timed out" or the error text).
    #[serde(default)]
    pub detail: String,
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
    fn tun_fallback_status_reports_system_proxy_and_reason() {
        let raw = r#"{
            "state": "DataPlaneOperational",
            "active_profile_id": "p",
            "mode": "system_proxy",
            "transport": "webrtc",
            "active_transport": "webrtc_system_proxy",
            "exit_node": "",
            "session_started_at": 0,
            "local_proxy_addr": "127.0.0.1:1080",
            "last_error": "",
            "fallback_reason": "tun_unavailable: wintun.dll not found"
        }"#;
        let s: StatusSnapshot = serde_json::from_str(raw).expect("fallback status");
        assert_eq!(s.mode, ConnectionMode::SystemProxy);
        assert!(s.state.is_operational());
        assert!(s.fallback_reason.starts_with("tun_unavailable"));
        assert!(!s.session_verified);
        assert!(s.endpoint.is_empty());
        assert!(s.stage.is_empty());
        // Without the field (normal TUN session) it decodes as empty.
        let ok: StatusSnapshot = serde_json::from_str(
            r#"{"state":"Disconnected","active_profile_id":"","mode":"tun","transport":"webrtc",
                "active_transport":"","exit_node":"","session_started_at":0,
                "local_proxy_addr":"","last_error":""}"#,
        )
        .expect("status without fallback_reason");
        assert!(ok.fallback_reason.is_empty());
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
        let t: TransportMode = serde_json::from_str("\"webrtc\"").unwrap();
        assert_eq!(t, TransportMode::Webrtc);
        assert_eq!(t.as_str(), "webrtc");
        // Legacy transport names are no longer accepted.
        assert!(serde_json::from_str::<TransportMode>("\"wss\"").is_err());
        assert!(serde_json::from_str::<TransportMode>("\"tcp\"").is_err());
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
        // A core without endpoint memory (or with nothing learned yet) sends
        // no endpoint_memory block.
        assert!(idle.endpoint_memory.is_none());
    }

    #[test]
    fn endpoint_memory_snapshot_deserializes_go_summary() {
        // Shape of Go's netmemory.Summary for a network with one learned
        // endpoint and one in cooldown; omitempty fields are absent on the
        // wire (the failing candidate has no ema_ms and no last_ok).
        let raw = r#"{
            "network": "wlan0:192.168.1.1",
            "last_winner": "203.0.113.5:3478",
            "lock": "8443",
            "candidates": [
                {
                    "candidate": "203.0.113.5:3478",
                    "ok": 4,
                    "fail": 0,
                    "success_rate": 1.0,
                    "ema_ms": 42.5,
                    "last_ok": 1767000000,
                    "order": 0
                },
                {
                    "candidate": "203.0.113.5:2053",
                    "ok": 0,
                    "fail": 2,
                    "success_rate": 0.0,
                    "cooling": true,
                    "cooldown_ms": 30000,
                    "order": 1
                }
            ]
        }"#;
        let m: EndpointMemorySnapshot = serde_json::from_str(raw).expect("memory summary");
        assert_eq!(m.network, "wlan0:192.168.1.1");
        assert_eq!(m.last_winner, "203.0.113.5:3478");
        assert_eq!(m.lock, "8443");
        assert_eq!(m.candidates.len(), 2);
        let first = &m.candidates[0];
        assert_eq!(first.candidate, "203.0.113.5:3478");
        assert_eq!(first.ok, 4);
        assert_eq!(first.ema_ms, 42.5);
        assert_eq!(first.last_ok, 1767000000);
        assert!(!first.cooling);
        let second = &m.candidates[1];
        assert_eq!(second.fail, 2);
        assert!(second.cooling);
        assert_eq!(second.cooldown_ms, 30000);
        assert_eq!(second.ema_ms, 0.0);
        assert_eq!(second.order, 1);

        // An empty memory: no lock, no winner, candidates is an empty list.
        let empty: EndpointMemorySnapshot =
            serde_json::from_str(r#"{"network":"default","candidates":[]}"#).expect("empty memory");
        assert_eq!(empty.network, "default");
        assert!(empty.last_winner.is_empty());
        assert!(empty.lock.is_empty());
        assert!(empty.candidates.is_empty());

        // get_stats carries the same summary as an optional block.
        let stats: StatsSnapshot = serde_json::from_str(
            r#"{
                "state": "DataPlaneOperational",
                "transport": "webrtc",
                "endpoint_memory": {
                    "network": "testnet",
                    "last_winner": "127.0.0.1:3478",
                    "candidates": [
                        {"candidate":"127.0.0.1:3478","ok":1,"fail":0,"success_rate":1.0,"ema_ms":12.0,"last_ok":1767000001,"order":0}
                    ]
                }
            }"#,
        )
        .expect("stats with endpoint memory");
        let mem = stats.endpoint_memory.expect("endpoint_memory block");
        assert_eq!(mem.network, "testnet");
        assert_eq!(mem.last_winner, "127.0.0.1:3478");
        assert!(mem.lock.is_empty());
        assert_eq!(mem.candidates.len(), 1);
        assert_eq!(mem.candidates[0].ema_ms, 12.0);
    }

    #[test]
    fn ping_result_deserializes_go_success_and_failure() {
        // controller.PingResult with OK=true: Target and Via present, Detail
        // omitted by `omitempty`.
        let ok: PingResult = serde_json::from_str(
            r#"{"ok":true,"rtt_ms":42,"target":"203.0.113.5:3478","via":"control"}"#,
        )
        .expect("ping success");
        assert!(ok.ok);
        assert_eq!(ok.rtt_ms, 42);
        assert_eq!(ok.target, "203.0.113.5:3478");
        assert_eq!(ok.via, "control");
        assert!(ok.detail.is_empty());

        // No session: OK=false, Detail "not connected", RTTMs/Via omitted.
        let not_connected: PingResult = serde_json::from_str(
            r#"{"ok":false,"rtt_ms":0,"target":"203.0.113.5:3478","detail":"not connected"}"#,
        )
        .expect("ping not connected");
        assert!(!not_connected.ok);
        assert_eq!(not_connected.detail, "not connected");
        assert_eq!(not_connected.rtt_ms, 0);
        assert!(not_connected.via.is_empty());

        // Timeout: Detail carries the error text, Target/Via omitted.
        let timeout: PingResult =
            serde_json::from_str(r#"{"ok":false,"rtt_ms":0,"detail":"ping timed out"}"#)
                .expect("ping timeout");
        assert!(!timeout.ok);
        assert_eq!(timeout.detail, "ping timed out");
        assert!(timeout.target.is_empty());
    }
}
