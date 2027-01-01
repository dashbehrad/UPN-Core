use std::path::PathBuf;
use std::time::Duration;

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::timeout;

use crate::error::{Result, UpnError};
use crate::models::{
    ClientHelloState, ConnectionMode, CoreVersionInfo, DiagnosticCheck, DnsConfig, DnsState,
    EndpointMemorySnapshot, MetricsSnapshot, ModeInfo, PingResult, ProfileSummary,
    SmartTunSettings, SmartTunTestResult, StatsSnapshot, StatusSnapshot,
};

pub const IPC_PROTOCOL_VERSION: u32 = 1;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
/// The daemon's `ping` does three control-channel probes with 2s timeouts
/// each, so it can take up to ~6 seconds before it answers.
const PING_TIMEOUT: Duration = Duration::from_secs(10);
/// `test_smarttun` runs a real WebRTC handshake and the core clamps its own
/// timeout to 15 s, so the IPC deadline has to sit above that.
const SMARTTUN_TEST_TIMEOUT: Duration = Duration::from_secs(20);
/// Request body of `set_smarttun`: the core unmarshals it straight into
/// `smarttun.Config`, so the field names are the struct's own.
fn smarttun_payload(settings: &SmartTunSettings) -> Value {
    serde_json::to_value(settings).unwrap_or_else(|_| json!({}))
}
/// Request body of `test_smarttun`: the candidate configuration nested under
/// `config` and a timeout the core clamps to 1000..15000 ms (default 5 s).
fn smarttun_test_payload(settings: &SmartTunSettings, timeout_ms: u32) -> Value {
    json!({ "config": smarttun_payload(settings), "timeout_ms": timeout_ms })
}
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

/// HMAC-SHA256(key = token, msg = nonce) as lowercase hex. The core's loopback
/// IPC listener (review M14) sends a random nonce and expects this answer
/// before it accepts any request, so a local process that grabbed a stale
/// loopback port cannot obtain the token.
#[cfg_attr(not(windows), allow(dead_code))]
fn hmac_sha256_hex(key: &str, msg: &str) -> String {
    use sha2::{Digest, Sha256};
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    let kb = key.as_bytes();
    if kb.len() > BLOCK {
        let d = Sha256::digest(kb);
        k[..d.len()].copy_from_slice(&d);
    } else {
        k[..kb.len()].copy_from_slice(kb);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg.as_bytes());
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Performs the loopback IPC handshake and then one request/response exchange.
///
/// The server speaks first: `{"upn_ipc_hello":1,"nonce":"<hex>"}`. The client
/// answers `{"upn_ipc_auth":"<hmac>"}` and only sends the request (which carries
/// the bearer token) after the server proves it knows the token with
/// `{"upn_ipc_ok":true}`.
#[cfg_attr(not(windows), allow(dead_code))]
async fn loopback_exchange(port: u16, token: &str, encoded: &[u8]) -> Result<String> {
    use tokio::net::TcpStream;
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|_| UpnError::CoreNotRunning)?;
    let mut reader = BufReader::new(stream);

    let mut hello = String::new();
    reader
        .read_line(&mut hello)
        .await
        .map_err(|e| UpnError::IPCConnectionFailed(e.to_string()))?;
    let hello: Value = serde_json::from_str(&hello).map_err(|_| UpnError::CoreNotRunning)?;
    if hello.get("upn_ipc_hello").and_then(Value::as_u64) != Some(1) {
        return Err(UpnError::CoreNotRunning);
    }
    let nonce = hello
        .get("nonce")
        .and_then(Value::as_str)
        .ok_or(UpnError::CoreNotRunning)?;
    let mut auth = serde_json::to_vec(&json!({ "upn_ipc_auth": hmac_sha256_hex(token, nonce) }))
        .map_err(|e| UpnError::IPCConnectionFailed(e.to_string()))?;
    auth.push(b'\n');
    let io_err = |e: std::io::Error| UpnError::IPCConnectionFailed(e.to_string());
    reader.get_mut().write_all(&auth).await.map_err(io_err)?;
    reader.get_mut().flush().await.map_err(io_err)?;

    let mut verdict = String::new();
    reader.read_line(&mut verdict).await.map_err(io_err)?;
    let verdict: Value = serde_json::from_str(&verdict)
        .map_err(|_| UpnError::IPCConnectionFailed("invalid IPC handshake reply".into()))?;
    if verdict.get("upn_ipc_ok").and_then(Value::as_bool) != Some(true) {
        // Not the core (or not the core holding our token): stop before the
        // request, which carries the bearer token, is written.
        return Err(UpnError::PermissionDenied(
            "IPC endpoint could not prove it holds the UPN IPC token".into(),
        ));
    }

    reader.get_mut().write_all(encoded).await.map_err(io_err)?;
    reader.get_mut().flush().await.map_err(io_err)?;
    let mut line = String::new();
    reader.read_line(&mut line).await.map_err(io_err)?;
    if line.is_empty() {
        return Err(UpnError::CoreNotRunning);
    }
    Ok(line)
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
        self.call_with_timeout(operation, payload, DEFAULT_TIMEOUT)
            .await
    }

    async fn call_with_timeout<T: DeserializeOwned>(
        &self,
        operation: &str,
        payload: Value,
        limit: Duration,
    ) -> Result<T> {
        // The core may still be starting, or briefly between pipe instances on
        // Windows. Retry a few times before reporting it as unavailable.
        let mut attempt = 0;
        loop {
            match self.call_once(operation, payload.clone(), limit).await {
                Err(UpnError::CoreNotRunning) if attempt < 4 => {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(120)).await;
                }
                other => return other,
            }
        }
    }

    async fn call_once<T: DeserializeOwned>(
        &self,
        operation: &str,
        payload: Value,
        limit: Duration,
    ) -> Result<T> {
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

        let line = timeout(limit, self.send_and_recv(&token, encoded))
            .await
            .map_err(|_| UpnError::IPCConnectionFailed(format!("IPC {operation} timed out")))??;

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
    async fn send_and_recv(&self, _token: &str, encoded: Vec<u8>) -> Result<String> {
        use tokio::net::UnixStream;
        let stream = UnixStream::connect(&self.socket_path)
            .await
            .map_err(|_| UpnError::CoreNotRunning)?;
        exchange(stream, &encoded).await
    }

    #[cfg(windows)]
    async fn send_and_recv(&self, token: &str, encoded: Vec<u8>) -> Result<String> {
        // Prefer the loopback TCP endpoint the core advertises next to the
        // token: it is unaffected by named-pipe integrity/ACL problems. Fall
        // back to the named pipe when the port file is absent or stale.
        if let Some(port) = self.loopback_port() {
            if let Ok(line) = loopback_exchange(port, token, &encoded).await {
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

    /// Import a `upn://v2/` URI. The Go core decrypts it and verifies the
    /// Ed25519 signature, so the Rust side never needs any profile crypto. A
    /// `upn://v1` URI is refused by the core with the reissue message.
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

    /// Per-hop session counters (`get_stats`), used by the settings/status UI.
    pub async fn get_stats(&self) -> Result<StatsSnapshot> {
        self.call("get_stats", json!({})).await
    }

    /// The learned endpoint memory of the active network (`get_endpoint_memory`):
    /// which server endpoint won on this network, success rate, EMA latency,
    /// cooldown state and the manual endpoint lock.
    pub async fn get_endpoint_memory(&self) -> Result<EndpointMemorySnapshot> {
        self.call("get_endpoint_memory", json!({})).await
    }

    /// Set or clear the manual endpoint lock (`set_endpoint_lock`). `lock` is a
    /// port ("8443"), a host or "host:port"; empty, "auto" or "none" returns
    /// to automatic ordering. Returns the updated memory summary.
    pub async fn set_endpoint_lock(&self, lock: &str) -> Result<EndpointMemorySnapshot> {
        self.call("set_endpoint_lock", json!({ "lock": lock }))
            .await
    }

    /// The DTLS ClientHello mimicry profile (`get_clienthello`): "auto"
    /// (random captured Chrome or Firefox hello per session), "chrome",
    /// "firefox" or "off" (plain pion hello), plus the accepted profiles.
    pub async fn get_clienthello(&self) -> Result<ClientHelloState> {
        self.call("get_clienthello", json!({})).await
    }
    /// Set the DTLS ClientHello mimicry profile (`set_clienthello`). Returns
    /// the stored profile and the accepted profiles.
    pub async fn set_clienthello(&self, profile: &str) -> Result<ClientHelloState> {
        self.call("set_clienthello", json!({ "profile": profile }))
            .await
    }
    pub async fn set_split(&self, mode: &str, selected: &[String]) -> Result<StatusSnapshot> {
        self.call("set_split", json!({ "mode": mode, "selected": selected }))
            .await
    }

    pub async fn get_mode(&self) -> Result<ModeInfo> {
        self.call("get_mode", json!({})).await
    }

    /// The Smart TUN handshake shaping configuration (`get_smarttun`):
    /// strategy, handshake MTU, fake TTL and junk count. The core always
    /// answers with a complete, valid configuration.
    pub async fn get_smarttun(&self) -> Result<SmartTunSettings> {
        self.call("get_smarttun", json!({})).await
    }
    /// Store the Smart TUN configuration (`set_smarttun`). The core validates
    /// it (an invalid value comes back as an IPC error with a message) and
    /// refuses the change while a connection is active, so the running stack
    /// keeps the settings it started with. Returns the stored configuration.
    pub async fn set_smarttun(&self, settings: &SmartTunSettings) -> Result<SmartTunSettings> {
        self.call("set_smarttun", smarttun_payload(settings)).await
    }
    /// Try a real WebRTC handshake to the active profile's server through
    /// the Smart TUN shaper with the candidate `settings` (`test_smarttun`).
    /// Success and failure both come back as a result (`ok`, `rtt_ms`,
    /// `stage`, `detail`); only a broken IPC link is an `Err`.
    pub async fn test_smarttun(
        &self,
        settings: &SmartTunSettings,
        timeout_ms: u32,
    ) -> Result<SmartTunTestResult> {
        self.call_with_timeout(
            "test_smarttun",
            smarttun_test_payload(settings, timeout_ms),
            SMARTTUN_TEST_TIMEOUT,
        )
        .await
    }
    pub async fn run_diagnostics(&self) -> Result<Vec<DiagnosticCheck>> {
        self.call("run_diagnostics", json!({})).await
    }

    /// Measure a real round trip to the VPN server on the active session
    /// (`ping`): three control-channel probes, best RTT in milliseconds.
    /// Returns `ok: false` with a `detail` reason ("not connected", timeout or
    /// the error text) instead of guessing when no session is up.
    pub async fn ping(&self) -> Result<PingResult> {
        self.call_with_timeout("ping", json!({}), PING_TIMEOUT)
            .await
    }

    pub async fn get_core_version(&self) -> Result<CoreVersionInfo> {
        self.call("get_core_version", json!({})).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    #[test]
    fn hmac_matches_rfc4231_case_2() {
        // RFC 4231 test case 2: key "Jefe", data "what do ya want for nothing?"
        let mac = hmac_sha256_hex("Jefe", "what do ya want for nothing?");
        assert_eq!(
            mac,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn smarttun_payload_uses_the_go_config_field_names() {
        let settings = SmartTunSettings {
            strategy: "disorder".into(),
            handshake_mtu: 80,
            fake_ttl: 5,
            junk_count: 3,
        };
        assert_eq!(
            smarttun_payload(&settings),
            json!({
                "strategy": "disorder",
                "handshake_mtu": 80,
                "fake_ttl": 5,
                "junk_count": 3
            })
        );
        // The default settings produce the core's default object.
        assert_eq!(
            smarttun_payload(&SmartTunSettings::default()),
            json!({
                "strategy": "auto",
                "handshake_mtu": 64,
                "fake_ttl": 4,
                "junk_count": 0
            })
        );
    }
    #[test]
    fn smarttun_test_payload_carries_candidate_config_and_timeout() {
        let settings = SmartTunSettings {
            strategy: "split".into(),
            handshake_mtu: 64,
            fake_ttl: 4,
            junk_count: 0,
        };
        assert_eq!(
            smarttun_test_payload(&settings, 5000),
            json!({
                "config": {
                    "strategy": "split",
                    "handshake_mtu": 64,
                    "fake_ttl": 4,
                    "junk_count": 0
                },
                "timeout_ms": 5000
            })
        );
    }
    /// A fake core on a loopback port. `allow` decides whether it proves
    /// knowledge of the token. Returns the port and the request line it saw
    /// after the handshake (None when the client stopped after a refusal).
    async fn fake_core(token: &str, allow: bool) -> (u16, tokio::task::JoinHandle<Option<String>>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let token = token.to_string();
        let handle = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut hello =
                serde_json::to_vec(&json!({"upn_ipc_hello": 1, "nonce": "00ff"})).unwrap();
            hello.push(b'\n');
            reader.get_mut().write_all(&hello).await.unwrap();
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let got: Value = serde_json::from_str(&line).unwrap();
            let expected = hmac_sha256_hex(&token, "00ff");
            let matched =
                got.get("upn_ipc_auth").and_then(Value::as_str) == Some(expected.as_str());
            let mut reply = serde_json::to_vec(&json!({"upn_ipc_ok": allow && matched})).unwrap();
            reply.push(b'\n');
            reader.get_mut().write_all(&reply).await.unwrap();
            if !(allow && matched) {
                let mut rest = String::new();
                // Either the client closes (Ok(0)) or it leaks the request.
                let _ = reader.read_line(&mut rest).await;
                return if rest.is_empty() { None } else { Some(rest) };
            }
            let mut req = String::new();
            reader.read_line(&mut req).await.unwrap();
            reader
                .get_mut()
                .write_all(b"{\"success\":true}\n")
                .await
                .unwrap();
            Some(req)
        });
        (port, handle)
    }

    #[tokio::test]
    async fn loopback_exchange_answers_challenge_then_sends_request() {
        let token = "a".repeat(64);
        let (port, handle) = fake_core(&token, true).await;
        let line = loopback_exchange(port, &token, b"{\"op\":\"get_status\"}\n")
            .await
            .unwrap();
        assert!(line.contains("\"success\":true"));
        let req = handle.await.unwrap();
        assert_eq!(req.as_deref(), Some("{\"op\":\"get_status\"}\n"));
    }

    #[tokio::test]
    async fn loopback_exchange_never_sends_token_to_a_squatter() {
        let token = "a".repeat(64);
        let (port, handle) = fake_core(&token, false).await;
        let err = loopback_exchange(port, &token, b"{\"auth_token\":\"secret\"}\n")
            .await
            .unwrap_err();
        assert!(matches!(err, UpnError::PermissionDenied(_)), "got {err:?}");
        let req = handle.await.unwrap();
        assert!(
            req.is_none(),
            "client sent the request after a refused handshake: {req:?}"
        );
    }
}
