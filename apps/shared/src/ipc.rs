use std::path::PathBuf;
use std::time::Duration;

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::timeout;

use crate::error::{Result, UpnError};
use crate::models::{
    CanonicalProfile, ConnectionMode, CoreVersionInfo, DiagnosticCheck, DnsConfig, DnsState,
    MetricsSnapshot, ModeInfo, ProfileSummary, StatsSnapshot, StatusSnapshot, TransportMode,
};

pub const IPC_PROTOCOL_VERSION: u32 = 1;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

async fn exchange<S>(mut stream: S, encoded: &[u8]) -> Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream
        .write_all(encoded)
        .await
        .map_err(|e| UpnError::IPCConnectionFailed(e.to_string()))?;
    stream
        .flush()
        .await
        .map_err(|e| UpnError::IPCConnectionFailed(e.to_string()))?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .await
        .map_err(|e| UpnError::IPCConnectionFailed(e.to_string()))?;
    if line.is_empty() {
        return Err(UpnError::CoreNotRunning);
    }
    Ok(line)
}

#[cfg(windows)]
async fn loopback_exchange(port: u16, encoded: &[u8]) -> Result<String> {
    use tokio::net::TcpStream;
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|_| UpnError::CoreNotRunning)?;
    exchange(stream, encoded).await
}

#[derive(Debug, Serialize)]
struct IpcRequest<'a> {
    request_id: String,
    protocol_version: u32,
    auth_token: &'a str,
    operation: &'a str,
    payload: Value,
}

#[derive(Debug, Deserialize)]
struct IpcError {
    code: String,
    #[allow(dead_code)]
    message_key: String,
    detail: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IpcResponse {
    #[allow(dead_code)]
    request_id: String,
    #[allow(dead_code)]
    protocol_version: u32,
    success: bool,
    result: Option<Value>,
    error: Option<IpcError>,
}

#[derive(Debug, Clone)]
pub struct IpcClient {
    socket_path: PathBuf,
    token_path: PathBuf,
}

impl IpcClient {
    pub fn new(socket_path: PathBuf, token_path: PathBuf) -> Self {
        Self {
            socket_path,
            token_path,
        }
    }

    pub fn default_paths() -> Self {
        #[cfg(windows)]
        let socket_path = PathBuf::from(r"\\.\pipe\upn-core-v1");
        #[cfg(windows)]
        let token_path = std::env::var_os("LOCALAPPDATA")
            .map(|p| PathBuf::from(p).join("UPN").join("upn-ipc.token"))
            .unwrap_or_else(|| std::env::temp_dir().join("upn-ipc.token"));

        #[cfg(not(windows))]
        let socket_path = if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
            PathBuf::from(xdg).join("upn").join("upnd.sock")
        } else {
            // Must match ipc.DefaultSocketPath(): a per-user private directory
            // instead of a predictable path in world-writable /tmp.
            let uid = unsafe { libc::geteuid() };
            PathBuf::from(format!("/tmp/upn-{uid}")).join("upnd.sock")
        };
        #[cfg(not(windows))]
        let token_path = socket_path
            .parent()
            .map(|p| p.join("upn-ipc.token"))
            .unwrap_or_else(|| PathBuf::from("upn-ipc.token"));

        Self::new(socket_path, token_path)
    }

    fn load_token(&self) -> Result<String> {
        let raw =
            std::fs::read_to_string(&self.token_path).map_err(|_| UpnError::CoreNotRunning)?;
        let tok = raw.trim().to_string();
        if tok.len() < 64 {
            return Err(UpnError::PermissionDenied("invalid IPC token".into()));
        }
        Ok(tok)
    }

    async fn call<T: DeserializeOwned>(&self, operation: &str, payload: Value) -> Result<T> {
        // The core may still be starting, or briefly between pipe instances on
        // Windows. Retry a few times before reporting it as unavailable.
        let mut attempt = 0;
        loop {
            match self.call_once(operation, payload.clone()).await {
                Err(UpnError::CoreNotRunning) if attempt < 4 => {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(120)).await;
                }
                other => return other,
            }
        }
    }

    async fn call_once<T: DeserializeOwned>(&self, operation: &str, payload: Value) -> Result<T> {
        let token = self.load_token()?;
        let req = IpcRequest {
            request_id: format!("req-{}", rand::random::<u64>()),
            protocol_version: IPC_PROTOCOL_VERSION,
            auth_token: &token,
            operation,
            payload,
        };
        let mut encoded =
            serde_json::to_vec(&req).map_err(|e| UpnError::IPCConnectionFailed(e.to_string()))?;
        encoded.push(b'\n');

        let line = timeout(DEFAULT_TIMEOUT, self.send_and_recv(encoded))
            .await
            .map_err(|_| UpnError::IPCConnectionFailed("IPC request timed out".into()))??;

        let resp: IpcResponse = serde_json::from_str(&line)
            .map_err(|e| UpnError::IPCConnectionFailed(format!("invalid IPC response: {e}")))?;

        if !resp.success {
            if let Some(err) = resp.error {
                return Err(UpnError::from_ipc_code(&err.code, err.detail));
            }
            return Err(UpnError::IPCConnectionFailed("unknown IPC error".into()));
        }
        let val = resp.result.unwrap_or(Value::Null);
        serde_json::from_value(val)
            .map_err(|e| UpnError::IPCConnectionFailed(format!("decode result: {e}")))
    }

    #[cfg(not(windows))]
    async fn send_and_recv(&self, encoded: Vec<u8>) -> Result<String> {
        use tokio::net::UnixStream;
        let stream = UnixStream::connect(&self.socket_path)
            .await
            .map_err(|_| UpnError::CoreNotRunning)?;
        exchange(stream, &encoded).await
    }

    #[cfg(windows)]
    async fn send_and_recv(&self, encoded: Vec<u8>) -> Result<String> {
        // Prefer the loopback TCP endpoint the core advertises next to the
        // token: it is unaffected by named-pipe integrity/ACL problems. Fall
        // back to the named pipe when the port file is absent or stale.
        if let Some(port) = self.loopback_port() {
            if let Ok(line) = loopback_exchange(port, &encoded).await {
                return Ok(line);
            }
        }
        self.pipe_exchange(&encoded).await
    }

    #[cfg(windows)]
    fn loopback_port(&self) -> Option<u16> {
        let port_path = self.token_path.parent()?.join("ipc-port");
        let raw = std::fs::read_to_string(port_path).ok()?;
        raw.trim().parse::<u16>().ok()
    }

    #[cfg(windows)]
    async fn pipe_exchange(&self, encoded: &[u8]) -> Result<String> {
        use tokio::net::windows::named_pipe::ClientOptions;
        let client = ClientOptions::new()
            .open(&self.socket_path)
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::PermissionDenied => UpnError::PermissionDenied(
                    "UPN Core IPC access was denied; run UPN as the same user".into(),
                ),
                _ => UpnError::CoreNotRunning,
            })?;
        exchange(client, encoded).await
    }

    pub async fn get_status(&self) -> Result<StatusSnapshot> {
        self.call("get_status", json!({})).await
    }

    pub async fn connect(&self, profile_id: Option<&str>) -> Result<StatusSnapshot> {
        self.call("connect", json!({ "profile_id": profile_id.unwrap_or("") }))
            .await
    }

    pub async fn disconnect(&self) -> Result<StatusSnapshot> {
        self.call("disconnect", json!({})).await
    }

    pub async fn cancel_connect(&self) -> Result<StatusSnapshot> {
        self.call("cancel_connect", json!({})).await
    }

    pub async fn list_profiles(&self) -> Result<Vec<ProfileSummary>> {
        self.call("list_profiles", json!({})).await
    }

    pub async fn import_profile(&self, profile: &CanonicalProfile) -> Result<ProfileSummary> {
        self.call("import_profile", json!({ "profile": profile }))
            .await
    }

    /// Import a `upn://` URI (v1 or v2). The Go core decodes v2 URIs and
    /// verifies their Ed25519 signature, so the Rust side never needs the v2
    /// signing primitives.
    pub async fn import_profile_uri(&self, uri: &str, password: &str) -> Result<ProfileSummary> {
        self.call(
            "import_profile",
            json!({ "uri": uri, "password": password }),
        )
        .await
    }

    pub async fn remove_profile(&self, profile_id: &str) -> Result<()> {
        let _: Value = self
            .call("remove_profile", json!({ "profile_id": profile_id }))
            .await?;
        Ok(())
    }

    pub async fn select_profile(&self, profile_id: &str) -> Result<StatusSnapshot> {
        self.call("select_profile", json!({ "profile_id": profile_id }))
            .await
    }

    pub async fn get_metrics(&self) -> Result<MetricsSnapshot> {
        self.call("get_metrics", json!({})).await
    }

    pub async fn set_dns(&self, dns: &DnsConfig) -> Result<DnsState> {
        self.call("set_dns", serde_json::to_value(dns).unwrap_or(json!({})))
            .await
    }

    pub async fn get_dns(&self) -> Result<DnsState> {
        self.call("get_dns", json!({})).await
    }

    pub async fn set_mode(&self, mode: ConnectionMode) -> Result<StatusSnapshot> {
        self.call("set_mode", json!({ "mode": mode })).await
    }

    pub async fn set_transport(&self, transport: TransportMode) -> Result<StatusSnapshot> {
        self.call("set_transport", json!({ "transport": transport }))
            .await
    }

    /// Per-hop session counters (`get_stats`), used by the settings/status UI.
    pub async fn get_stats(&self) -> Result<StatsSnapshot> {
        self.call("get_stats", json!({})).await
    }

    pub async fn set_split(&self, mode: &str, selected: &[String]) -> Result<StatusSnapshot> {
        self.call("set_split", json!({ "mode": mode, "selected": selected }))
            .await
    }

    pub async fn get_mode(&self) -> Result<ModeInfo> {
        self.call("get_mode", json!({})).await
    }

    pub async fn run_diagnostics(&self) -> Result<Vec<DiagnosticCheck>> {
        self.call("run_diagnostics", json!({})).await
    }

    pub async fn get_core_version(&self) -> Result<CoreVersionInfo> {
        self.call("get_core_version", json!({})).await
    }
}
