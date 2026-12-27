use thiserror::Error;

pub type Result<T> = std::result::Result<T, UpnError>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum UpnError {
    #[error("UPN Core is not running")]
    CoreNotRunning,
    #[error("UPN Core protocol version mismatch: {0}")]
    CoreVersionMismatch(String),
    #[error("Permission denied: {0}")]
    PermissionDenied(String),
    #[error("Wintun driver is missing")]
    TunnelDriverMissing,
    #[error("Tunnel initialization failed: {0}")]
    TunnelInitializationFailed(String),
    #[error("Invalid configuration: {0}")]
    InvalidConfiguration(String),
    #[error("Configuration decryption failed")]
    ConfigurationDecryptionFailed,
    #[error("Unsupported configuration version: {0}")]
    UnsupportedConfigurationVersion(String),
    #[error("Transport unavailable: {0}")]
    TransportUnavailable(String),
    #[error("Server unreachable: {0}")]
    ServerUnreachable(String),
    #[error("Port already in use: {0}")]
    PortAlreadyInUse(String),
    #[error("DNS configuration failed: {0}")]
    DNSConfigurationFailed(String),
    #[error("Route configuration failed: {0}")]
    RouteConfigurationFailed(String),
    #[error("Proxy configuration failed: {0}")]
    ProxyConfigurationFailed(String),
    #[error("IPC connection failed: {0}")]
    IPCConnectionFailed(String),
    #[error("IO error: {0}")]
    Io(String),
}

impl UpnError {
    pub fn message_key(&self) -> &'static str {
        match self {
            UpnError::CoreNotRunning => "error.core_not_running",
            UpnError::CoreVersionMismatch(_) => "error.core_version_mismatch",
            UpnError::PermissionDenied(_) => "error.permission_denied",
            UpnError::TunnelDriverMissing => "error.tunnel_driver_missing",
            UpnError::TunnelInitializationFailed(_) => "error.tunnel_init_failed",
            UpnError::InvalidConfiguration(_) => "error.invalid_configuration",
            UpnError::ConfigurationDecryptionFailed => "error.decryption_failed",
            UpnError::UnsupportedConfigurationVersion(_) => "error.unsupported_version",
            UpnError::TransportUnavailable(_) => "error.transport_unavailable",
            UpnError::ServerUnreachable(_) => "error.server_unreachable",
            UpnError::PortAlreadyInUse(_) => "error.port_in_use",
            UpnError::DNSConfigurationFailed(_) => "error.dns_failed",
            UpnError::RouteConfigurationFailed(_) => "error.route_failed",
            UpnError::ProxyConfigurationFailed(_) => "error.proxy_failed",
            UpnError::IPCConnectionFailed(_) => "error.ipc_failed",
            UpnError::Io(_) => "error.io",
        }
    }

    pub fn from_ipc_code(code: &str, detail: Option<String>) -> Self {
        let d = detail.unwrap_or_default();
        match code {
            "CoreNotRunning" => UpnError::CoreNotRunning,
            "CoreVersionMismatch" => UpnError::CoreVersionMismatch(d),
            "PermissionDenied" => UpnError::PermissionDenied(d),
            "TunnelDriverMissing" => UpnError::TunnelDriverMissing,
            "TunnelInitializationFailed" => UpnError::TunnelInitializationFailed(d),
            "InvalidConfiguration" => UpnError::InvalidConfiguration(d),
            "ConfigurationDecryptionFailed" => UpnError::ConfigurationDecryptionFailed,
            "UnsupportedConfigurationVersion" => UpnError::UnsupportedConfigurationVersion(d),
            "TransportUnavailable" => UpnError::TransportUnavailable(d),
            "ServerUnreachable" => UpnError::ServerUnreachable(d),
            "PortAlreadyInUse" => UpnError::PortAlreadyInUse(d),
            "DNSConfigurationFailed" => UpnError::DNSConfigurationFailed(d),
            "RouteConfigurationFailed" => UpnError::RouteConfigurationFailed(d),
            "ProxyConfigurationFailed" => UpnError::ProxyConfigurationFailed(d),
            "IPCConnectionFailed" => UpnError::IPCConnectionFailed(d),
            _ => UpnError::Io(format!("{code}: {d}")),
        }
    }
}
