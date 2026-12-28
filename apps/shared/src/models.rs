use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ConnectionState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
    Disconnecting,
    Error,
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
