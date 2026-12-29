use std::fs;
use std::io::{self, Write};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use upn_shared::configuration::export_to_uri;
use upn_shared::models::{
    CanonicalProfile, ClientCredentials, DnsConfig, ProfileMetadata, RoutingPolicy, VpnAddresses,
};
use uuid::Uuid;

pub const SERVER_CONFIG_PATH: &str = "/etc/upn/server.json";
pub const CLIENTS_DB_PATH: &str = "/etc/upn/clients.json";
pub const FIREWALL_LOG_PATH: &str = "/etc/upn/firewall-changes.json";
pub const SERVER_PIN_PATH: &str = "/etc/upn/certs/server.pin";
/// Pinned DTLS certificate fingerprint of the WebRTC listener, written by upnd
/// next to the DTLS certificate (same value every `upn://v2` profile pins).
pub const WEBRTC_PIN_PATH: &str = "/etc/upn/certs/webrtc.pin";
/// Hex Ed25519 public key that signs `upn://v2` profiles (server identity).
pub const WEBRTC_IDENTITY_PUB_PATH: &str = "/etc/upn/certs/identity_ed25519.pub";
pub const SERVER_STATE_DIR: &str = "/etc/upn";
const SERVER_CERTS_SUBDIR: &str = "certs";
pub const DEFAULT_TUNNEL_SUBNET: &str = "10.88.0.0/24";
pub const DEFAULT_TUNNEL_IPV6_PREFIX: &str = "fd88::";
/// Default UDP port of the WebRTC Direct listener (not 443, so it is not
/// mistaken for HTTPS and does not collide with a web server).
pub const DEFAULT_WEBRTC_PORT: u16 = 3478;
/// Default alternate WebRTC UDP ports, offered when the main one is blocked.
/// 8443 and 2053 are the usual "second choice" ports (8443 is in many
/// corporate allow-lists; 2053 is Cloudflare's alternate HTTPS port), both
/// well above the privileged range so the daemon can bind them unprivileged.
pub const DEFAULT_WEBRTC_ALT_PORTS: [u16; 2] = [8443, 2053];
/// Server-side MTU for WebRTC profiles; the Go core clamps it to 1100..=1150.
pub const DEFAULT_WEBRTC_MTU: u16 = 1100;
/// System account that owns the server state and runs the systemd unit
/// (`User=upn`, `Group=upn`).
pub const SERVICE_GROUP: &str = "upn";

/// Extract the numeric gid of `name` from an `/etc/group` formatted database.
fn parse_group_gid(content: &str, name: &str) -> Option<u32> {
    content.lines().find_map(|line| {
        let mut fields = line.split(':');
        if fields.next()? != name {
            return None;
        }
        fields.next()?; // password placeholder
        fields.next()?.parse().ok()
    })
}

/// Resolve the gid of the `upn` group. The systemd unit runs upnd as user and
/// group `upn`, so the wizard has to hand files to that group explicitly; the
/// gid comes from the host account database (with a `getent` fallback for
/// NSS-backed directories) instead of being assumed.
fn upn_group_gid() -> Option<u32> {
    fs::read_to_string("/etc/group")
        .ok()
        .and_then(|content| parse_group_gid(&content, SERVICE_GROUP))
        .or_else(|| {
            Command::new("getent")
                .args(["group", SERVICE_GROUP])
                .output()
                .ok()
                .filter(|out| out.status.success())
                .and_then(|out| {
                    parse_group_gid(&String::from_utf8_lossy(&out.stdout), SERVICE_GROUP)
                })
        })
}

/// Apply a file mode and, when the gid is known, `uid:gid` ownership.
#[cfg(unix)]
fn restrict_path(path: &Path, mode: u32, uid: u32, gid: Option<u32>) -> io::Result<()> {
    use std::os::unix::fs::{chown, PermissionsExt};
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    if let Some(gid) = gid {
        chown(path, Some(uid), Some(gid))?;
    }
    Ok(())
}

/// The wizard runs as root, but upnd reads its config and client database as
/// the unprivileged `upn` user and persists its TLS key, certificate and pin
/// in `/etc/upn/certs`. Setting the mode alone leaves files owned by
/// `root:root`, which the `upn` user cannot read (server.json, clients.json)
/// or rewrite (certs); so change ownership to root:<upn group> as well.
#[cfg(unix)]
fn restrict_to_root_and_upn_group(path: &Path, mode: u32) {
    let gid = upn_group_gid();
    if let Err(err) = restrict_path(path, mode, 0, gid) {
        eprintln!(
            "WARNING: could not set owner root:{} and mode {mode:o} on {}: {err}",
            SERVICE_GROUP,
            path.display()
        );
    }
    if gid.is_none() {
        eprintln!(
            "WARNING: group '{}' does not exist; {} stays owned by the calling user and upnd may be unable to access it",
            SERVICE_GROUP,
            path.display()
        );
    }
}

#[cfg(not(unix))]
fn restrict_to_root_and_upn_group(_path: &Path, _mode: u32) {}

/// Create `/etc/upn` and `/etc/upn/certs` with the ownership and modes the
/// service expects: the state directory is traversable by the `upn` group and
/// the certs directory is group-writable because upnd generates the key,
/// certificate and pin there.
fn prepare_server_directories(base: &Path) -> Result<(), String> {
    let certs = base.join(SERVER_CERTS_SUBDIR);
    fs::create_dir_all(&certs).map_err(|e| format!("cannot create {}: {e}", certs.display()))?;
    restrict_to_root_and_upn_group(base, 0o750);
    restrict_to_root_and_upn_group(&certs, 0o770);
    Ok(())
}

/// The unit runs upnd as `User=upn Group=upn`. The installer creates that
/// account; recreate whatever is missing so the wizard always has a valid
/// chown target and the service can start under its own identity.
#[cfg(unix)]
fn ensure_service_identity() -> Result<(), String> {
    if upn_group_gid().is_none() {
        let status = Command::new("groupadd")
            .args(["--system", SERVICE_GROUP])
            .status()
            .map_err(|e| format!("cannot run groupadd: {e}"))?;
        if !status.success() {
            return Err(format!(
                "cannot create the '{}' system group required by upn-server",
                SERVICE_GROUP
            ));
        }
    }
    let user_exists = Command::new("id")
        .args(["-u", SERVICE_GROUP])
        .output()
        .is_ok_and(|out| out.status.success());
    if !user_exists {
        let status = Command::new("useradd")
            .args([
                "--system",
                "--gid",
                SERVICE_GROUP,
                "--no-create-home",
                "--home-dir",
                "/nonexistent",
                "--shell",
                "/usr/sbin/nologin",
                SERVICE_GROUP,
            ])
            .status()
            .map_err(|e| format!("cannot run useradd: {e}"))?;
        if !status.success() {
            return Err(format!(
                "cannot create the '{}' system user required by upn-server",
                SERVICE_GROUP
            ));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_service_identity() -> Result<(), String> {
    Err("The UPN server installer is supported on Linux only.".into())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub display_name: String,
    pub public_endpoint: String,
    pub network_interface: String,
    pub role: String,
    #[serde(default)]
    pub transports: Vec<String>,
    #[serde(default)]
    pub quic_port: Option<u16>,
    #[serde(default)]
    pub tcp_tls_port: Option<u16>,
    #[serde(default)]
    pub ws_port: Option<u16>,
    #[serde(default)]
    pub relay_port: Option<u16>,
    /// WebRTC Direct UDP listener. `None` keeps a legacy (v1) server config
    /// working: the Go daemon only starts the WebRTC listener when set.
    #[serde(default)]
    pub webrtc_port: Option<u16>,
    /// Additional WebRTC UDP ports the listener binds (alternates).
    #[serde(default)]
    pub webrtc_alt_ports: Vec<u16>,
    #[serde(default)]
    pub webrtc_dtls_cert_path: String,
    #[serde(default)]
    pub webrtc_dtls_key_path: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub tls_cert_path: String,
    #[serde(default)]
    pub tls_key_path: String,
    pub ipv4_subnet: String,
    #[serde(default)]
    pub ipv6_subnet: String,
    #[serde(default)]
    pub dns_resolvers: Vec<String>,
    pub mtu: u16,
    pub max_peers: u32,
    #[serde(default)]
    pub exit_node_enabled: bool,
    #[serde(default)]
    pub admin_identity: String,
    #[serde(default)]
    pub server_peer_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientRecord {
    pub client_id: String,
    pub name: String,
    pub public_key: String,
    /// SHA-256 (hex) of the client's enrollment auth token. When present, upnd
    /// requires the client to present the matching token in its tunnel header.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auth_token_sha256: String,
    /// Hex of the WebRTC credential key derived from the auth token; the
    /// WebRTC listener derives the client's ICE ufrags from it. Empty for
    /// legacy records, which cannot use WebRTC.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub credential_key: String,
    pub ipv4_cidr: String,
    pub ipv6_cidr: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub revoked: bool,
}

pub fn is_server_installed() -> bool {
    Path::new(SERVER_CONFIG_PATH).exists()
}

pub fn validate_ubuntu_or_debian(os_release_content: &str) -> Result<(String, String), String> {
    let mut id = String::new();
    let mut version_id = String::new();
    for line in os_release_content.lines() {
        if let Some(v) = line.strip_prefix("ID=") {
            id = v.trim_matches('"').to_lowercase();
        } else if let Some(v) = line.strip_prefix("VERSION_ID=") {
            version_id = v.trim_matches('"').to_string();
        }
    }
    if id != "ubuntu" && id != "debian" {
        return Err(format!(
            "Unsupported OS: '{id}'. UPN server installer supports ONLY Ubuntu and Debian."
        ));
    }
    Ok((id, version_id))
}

pub fn check_port_available(port: u16) -> bool {
    TcpListener::bind(("0.0.0.0", port)).is_ok()
}

/// UDP bind check for the WebRTC listener ports.
pub fn check_udp_port_available(port: u16) -> bool {
    UdpSocket::bind(("0.0.0.0", port)).is_ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortProto {
    Tcp,
    Udp,
}

impl PortProto {
    pub fn suffix(self) -> &'static str {
        match self {
            PortProto::Tcp => "tcp",
            PortProto::Udp => "udp",
        }
    }
}

fn prompt(label: &str, default: Option<&str>) -> io::Result<String> {
    if let Some(d) = default {
        print!("{label} [{d}]: ");
    } else {
        print!("{label}: ");
    }
    io::stdout().flush()?;
    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    let trimmed = buf.trim().to_string();
    if trimmed.is_empty() {
        Ok(default.unwrap_or("").to_string())
    } else {
        Ok(trimmed)
    }
}

pub fn prompt_hidden_password(label: &str) -> io::Result<String> {
    print!("{label}: ");
    io::stdout().flush()?;
    enable_raw_mode()?;
    let mut pass = String::new();
    let res = loop {
        if let Event::Key(k) = event::read()? {
            if k.kind == KeyEventKind::Release {
                continue;
            }
            if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c') {
                break Err(io::Error::new(io::ErrorKind::Interrupted, "Cancelled"));
            }
            match k.code {
                KeyCode::Enter | KeyCode::Char('\r') | KeyCode::Char('\n') => break Ok(pass),
                KeyCode::Backspace => {
                    pass.pop();
                }
                KeyCode::Char(c) => pass.push(c),
                _ => {}
            }
        }
    };
    let _ = disable_raw_mode();
    println!();
    res
}

fn detect_default_interface() -> String {
    if let Ok(out) = Command::new("sh")
        .args([
            "-c",
            "ip route show default 2>/dev/null | awk '{print $5; exit}'",
        ])
        .output()
    {
        let iface = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !iface.is_empty() {
            return iface;
        }
    }
    "eth0".to_string()
}

fn detect_public_ip() -> Option<String> {
    if let Ok(out) = Command::new("sh")
        .args(["-c", "hostname -I 2>/dev/null | awk '{print $1}'"])
        .output()
    {
        let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !ip.is_empty() {
            return Some(ip);
        }
    }
    None
}

fn prompt_port(label: &str, default_port: u16, used: &[u16], proto: PortProto) -> io::Result<u16> {
    loop {
        let raw = prompt(label, Some(&default_port.to_string()))?;
        let Ok(p) = raw.parse::<u16>() else {
            println!("Invalid port number.");
            continue;
        };
        if p == 0 {
            println!("Port must be 1..65535.");
            continue;
        }
        if used.contains(&p) {
            println!("Port {p} is already assigned to another UPN listener.");
            continue;
        }
        let free = match proto {
            PortProto::Tcp => check_port_available(p),
            PortProto::Udp => check_udp_port_available(p),
        };
        if !free {
            println!(
                "{} port {p} is already in use on this host.",
                proto.suffix().to_uppercase()
            );
            continue;
        }
        return Ok(p);
    }
}

/// Parse a comma- or space-separated list of UDP ports (`"8443, 2053"`).
/// Returns `None` for the skip words (empty, `none`, `-`, `0`) and for an
/// invalid entry the message to show the operator.
fn parse_udp_port_list(raw: &str) -> Result<Option<Vec<u16>>, String> {
    let trimmed = raw.trim().to_lowercase();
    if trimmed.is_empty() || trimmed == "none" || trimmed == "-" || trimmed == "0" {
        return Ok(None);
    }
    let mut ports: Vec<u16> = Vec::new();
    for part in trimmed.split([',', ' ', ';']) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Ok(p) = part.parse::<u16>() else {
            return Err(format!("Invalid port number '{part}'."));
        };
        if p == 0 {
            return Err("Port must be 1..65535.".to_string());
        }
        if ports.contains(&p) {
            return Err(format!("Port {p} is listed twice."));
        }
        ports.push(p);
    }
    if ports.is_empty() {
        return Ok(None);
    }
    Ok(Some(ports))
}

/// Prompt for optional UDP ports (the WebRTC alternate ports), a comma-
/// separated list. An empty answer, `none`, `-` or `0` skips them all.
fn prompt_optional_udp_ports(
    label: &str,
    defaults: &[u16],
    used: &[u16],
) -> io::Result<Vec<u16>> {
    let default_text = defaults
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    loop {
        let raw = prompt(label, Some(&default_text))?;
        let ports = match parse_udp_port_list(&raw) {
            Ok(Some(ports)) => ports,
            Ok(None) => return Ok(Vec::new()),
            Err(msg) => {
                println!("{msg} (or 'none' to skip)");
                continue;
            }
        };
        let mut ok = true;
        for &p in &ports {
            if used.contains(&p) {
                println!("Port {p} is already assigned to another UPN listener.");
                ok = false;
                break;
            }
            if !check_udp_port_available(p) {
                println!("UDP port {p} is already in use on this host.");
                ok = false;
                break;
            }
        }
        if !ok {
            continue;
        }
        return Ok(ports);
    }
}

pub fn run_install_wizard() -> Result<(), String> {
    // Pre-flight OS validation before any system modification
    let os_rel = fs::read_to_string("/etc/os-release")
        .map_err(|e| format!("Cannot read /etc/os-release: {e}"))?;
    let (distro, ver) = validate_ubuntu_or_debian(&os_rel)?;
    println!("Detected supported OS: {distro} {ver}");

    if !Path::new("/run/systemd/system").exists() {
        return Err("systemd is required but not active on this host.".into());
    }
    if !Path::new("/dev/net/tun").exists() {
        return Err("/dev/net/tun is not available.".into());
    }
    if unsafe_euid() != 0 {
        return Err("Root privileges are required to run `upn server install`.".into());
    }
    ensure_service_identity()?;

    println!("\n=== UPN Server Setup (3 Steps) ===");
    println!("Press Enter to accept defaults in [brackets].\n");

    // Step 1/3: Server Endpoint & Ports
    let detected_ip = detect_public_ip();
    let public_endpoint = prompt("Step 1/3 - Public IP or domain", detected_ip.as_deref())
        .map_err(|e| e.to_string())?;
    if public_endpoint.is_empty() {
        return Err("Public IP or domain is required.".into());
    }

    // The M4 server is WebRTC-only: one UDP listener (plus an optional
    // alternate UDP port for networks that block the first one). Legacy
    // WSS/TCP listeners stay available for existing configs but are not
    // written to new server.json files.
    let mut used_ports = Vec::new();
    let webrtc_p = prompt_port(
        "WebRTC UDP port",
        DEFAULT_WEBRTC_PORT,
        &used_ports,
        PortProto::Udp,
    )
    .map_err(|e| e.to_string())?;
    used_ports.push(webrtc_p);
    let webrtc_alt = prompt_optional_udp_ports(
        "WebRTC alternate UDP ports, comma-separated ('none' to skip)",
        &DEFAULT_WEBRTC_ALT_PORTS,
        &used_ports,
    )
    .map_err(|e| e.to_string())?;
    used_ports.extend(webrtc_alt.iter().copied());
    let udp_ports = used_ports.clone();

    // Step 2/3: Firewall & Systemd Service
    println!(
        "\nStep 2/3 - Configuring firewall (UDP ports {:?}) and systemd service...",
        udp_ports
    );
    if !prompt("Apply firewall rules and start service? (y/n)", Some("y"))
        .map_err(|e| e.to_string())?
        .eq_ignore_ascii_case("y")
    {
        return Err("Setup cancelled by user.".into());
    }

    prepare_server_directories(Path::new(SERVER_STATE_DIR))?;
    enable_ip_forwarding();
    let cfg = ServerConfig {
        display_name: "UPN Gateway".to_string(),
        public_endpoint: public_endpoint.clone(),
        network_interface: detect_default_interface(),
        role: "gateway".to_string(),
        transports: vec!["webrtc-direct".into()],
        quic_port: None,
        tcp_tls_port: None,
        ws_port: None,
        relay_port: None,
        webrtc_port: Some(webrtc_p),
        webrtc_alt_ports: webrtc_alt,
        webrtc_dtls_cert_path: "/etc/upn/certs/webrtc_dtls_cert.pem".to_string(),
        webrtc_dtls_key_path: "/etc/upn/certs/webrtc_dtls_key.pem".to_string(),
        domain: public_endpoint,
        tls_cert_path: "/etc/upn/certs/fullchain.pem".to_string(),
        tls_key_path: "/etc/upn/certs/privkey.pem".to_string(),
        ipv4_subnet: DEFAULT_TUNNEL_SUBNET.to_string(),
        ipv6_subnet: format!("{DEFAULT_TUNNEL_IPV6_PREFIX}/64"),
        dns_resolvers: vec!["1.1.1.1".to_string(), "9.9.9.9".to_string()],
        mtu: DEFAULT_WEBRTC_MTU,
        max_peers: 250,
        exit_node_enabled: true,
        admin_identity: "admin".to_string(),
        server_peer_id: format!("peer-{}", Uuid::new_v4()),
    };
    let json = serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?;
    fs::write(SERVER_CONFIG_PATH, json).map_err(|e| e.to_string())?;
    restrict_to_root_and_upn_group(Path::new(SERVER_CONFIG_PATH), 0o640);
    let backend = detect_firewall_backend();
    if let Some(backend) = backend {
        let applied = apply_firewall(&backend, &[], &udp_ports);
        if !applied {
            println!(
                "WARNING: Some firewall rules could not be applied. Manually open UDP ports: {:?}",
                udp_ports
            );
        }
        let record = serde_json::json!({
            "backend": backend,
            "ports": Vec::<u16>::new(),
            "udp_ports": udp_ports,
            "applied": applied
        });
        fs::write(
            FIREWALL_LOG_PATH,
            serde_json::to_vec_pretty(&record).unwrap(),
        )
        .map_err(|e| e.to_string())?;
    } else {
        println!(
            "WARNING: No supported firewall backend found. Manually open UDP ports: {:?}",
            udp_ports
        );
        fs::write(
            FIREWALL_LOG_PATH,
            serde_json::json!({
                "backend": "none",
                "ports": Vec::<u16>::new(),
                "udp_ports": udp_ports,
                "applied": false
            })
            .to_string(),
        )
        .map_err(|e| e.to_string())?;
    }
    restrict_to_root_and_upn_group(Path::new(FIREWALL_LOG_PATH), 0o640);

    let _ = Command::new("systemctl").args(["daemon-reload"]).status();
    let _ = Command::new("systemctl")
        .args(["enable", "upn-server"])
        .status();
    let _ = Command::new("systemctl")
        .args(["restart", "upn-server"])
        .status();

    let server_pin = obtain_server_pin(&cfg)?;
    // The service may have created its own files in the meantime; re-assert
    // the directory ownership so upnd can keep writing its TLS material.
    prepare_server_directories(Path::new(SERVER_STATE_DIR))?;
    fs::write(SERVER_PIN_PATH, format!("{server_pin}\n")).map_err(|e| e.to_string())?;
    restrict_to_root_and_upn_group(Path::new(SERVER_PIN_PATH), 0o640);
    println!("Server certificate pin: {server_pin}");
    println!("Verify this pin matches the one shown on every client device before connecting.");
    if let Ok(webrtc_pin) = obtain_webrtc_pin() {
        println!("Server DTLS fingerprint (pinned by upn://v2 profiles): {webrtc_pin}");
    }

    // Step 3/3: Initial Client Profile
    println!("\nStep 3/3 - Generating initial client configuration...");
    let client_name = prompt("Client name", Some("client-1")).map_err(|e| e.to_string())?;
    let password =
        prompt_hidden_password("Export password for client config").map_err(|e| e.to_string())?;
    let uri = create_and_register_client(&cfg, &client_name, &password)?;
    let out_file = format!("{client_name}.upn");
    fs::write(&out_file, &uri).map_err(|e| e.to_string())?;
    println!("\nSaved client configuration to {out_file}");
    println!("URI: {uri}");
    Ok(())
}

fn enable_ip_forwarding() {
    // Raw IPv4 tunnels (UPN2 over TCP or WebSocket) only work when the kernel
    // forwards packets between the upn-srv0 TUN device and the internet.
    let _ = fs::create_dir_all("/etc/sysctl.d");
    let _ = fs::write(
        "/etc/sysctl.d/99-upn-forward.conf",
        "net.ipv4.ip_forward=1\n",
    );
    let _ = Command::new("sysctl")
        .args(["-w", "net.ipv4.ip_forward=1"])
        .status();
    let _ = fs::write("/proc/sys/net/ipv4/ip_forward", "1\n");
}

/// Persist the client database and hand it to the `upn` group, because upnd
/// authenticates tunnel clients by reading it as the unprivileged service user.
pub fn save_clients(clients: &[ClientRecord]) -> Result<(), String> {
    fs::write(
        CLIENTS_DB_PATH,
        serde_json::to_string_pretty(clients).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    restrict_to_root_and_upn_group(Path::new(CLIENTS_DB_PATH), 0o640);
    Ok(())
}

/// Create a client and return the profile URI to hand to the device.
///
/// A server config with `webrtc_port` gets a signed `upn://v2` profile from
/// the Go core (`upnd -server-config ... -add-client <name>`), which owns the
/// v2 format, the Ed25519 signature, the DTLS fingerprint and the WebRTC
/// credential key. A legacy config without `webrtc_port` keeps the old
/// `upn://v1` path so existing servers keep working until the legacy
/// transports are removed (M8).
pub fn create_and_register_client(
    cfg: &ServerConfig,
    name: &str,
    password: &str,
) -> Result<String, String> {
    if uses_webrtc_enrollment(cfg) {
        create_webrtc_v2_client(name, password)
    } else {
        create_legacy_v1_client(cfg, name, password)
    }
}

/// True when this server config has a WebRTC UDP listener, so new clients are
/// enrolled as signed `upn://v2` profiles by the Go core.
pub fn uses_webrtc_enrollment(cfg: &ServerConfig) -> bool {
    cfg.webrtc_port.is_some_and(|p| p > 0)
}

/// Locate the upnd binary that matches this CLI: a sibling of the running
/// executable first (tarball layout), then the installed path, then PATH.
fn find_upnd_binary() -> String {
    let exe_name = if cfg!(windows) { "upnd.exe" } else { "upnd" };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(exe_name);
            if sibling.is_file() {
                return sibling.to_string_lossy().into_owned();
            }
        }
    }
    let installed = Path::new("/usr/local/bin").join(exe_name);
    if installed.is_file() {
        return installed.to_string_lossy().into_owned();
    }
    exe_name.to_string()
}

/// Enroll one client through the Go core. upnd appends the record (with its
/// `credential_key`) to clients.json and prints the encrypted `upn://v2` URI
/// on stdout; diagnostics go to stderr.
fn create_webrtc_v2_client(name: &str, password: &str) -> Result<String, String> {
    if password.is_empty() {
        return Err("a profile password is required to encrypt the upn://v2 profile".into());
    }
    let upnd = find_upnd_binary();
    let output = Command::new(&upnd)
        .args(["-server-config", SERVER_CONFIG_PATH, "-add-client", name])
        // The password goes through the environment, not argv, so it is not
        // visible in the process list.
        .env("UPN_PROFILE_PASSWORD", password)
        .output()
        .map_err(|e| format!("could not run {upnd} -add-client: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        return Err(format!(
            "upnd -add-client failed: {}",
            if detail.is_empty() {
                "no error output"
            } else {
                detail
            }
        ));
    }
    // upnd rewrites clients.json atomically with mode 0600 as the calling
    // user (root in the wizard). Hand it back to root:<upn group> 0640 so the
    // unprivileged upnd service can read the new client record.
    restrict_to_root_and_upn_group(Path::new(CLIENTS_DB_PATH), 0o640);
    let uri = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !uri.starts_with("upn://v2/") {
        let preview: String = uri.chars().take(32).collect();
        return Err(format!(
            "upnd -add-client did not print a upn://v2 profile (got {preview:?})"
        ));
    }
    Ok(uri)
}

/// Legacy `upn://v1` enrollment for server configs that predate WebRTC.
fn create_legacy_v1_client(
    cfg: &ServerConfig,
    name: &str,
    password: &str,
) -> Result<String, String> {
    let mut clients: Vec<ClientRecord> = if Path::new(CLIENTS_DB_PATH).exists() {
        let raw = fs::read_to_string(CLIENTS_DB_PATH).map_err(|e| e.to_string())?;
        serde_json::from_str(&raw).unwrap_or_default()
    } else {
        Vec::new()
    };

    let idx = allocate_ipv4_host(&clients)?;
    let server_pin = read_server_pin()?;
    let client_id = Uuid::new_v4().to_string();
    let mut tok_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut tok_bytes);
    let auth_token: String = tok_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let auth_token_sha256: String = Sha256::digest(auth_token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    let rec = ClientRecord {
        client_id: client_id.clone(),
        name: name.to_string(),
        public_key: format!("pk-{client_id}"),
        auth_token_sha256,
        credential_key: String::new(),
        ipv4_cidr: client_ipv4_cidr(idx),
        ipv6_cidr: format!("{}{idx}/64", DEFAULT_TUNNEL_IPV6_PREFIX),
        issued_at: now,
        expires_at: 0,
        revoked: false,
    };
    clients.push(rec.clone());
    save_clients(&clients)?;

    let mut endpoints = Vec::new();
    if let Some(p) = cfg.ws_port {
        endpoints.push(format!("{}:{p}", cfg.public_endpoint));
    }
    if let Some(p) = cfg.tcp_tls_port {
        endpoints.push(format!("{}:{p}", cfg.public_endpoint));
    }
    if let Some(p) = cfg.quic_port {
        endpoints.push(format!("{}:{p}", cfg.public_endpoint));
    }

    let profile = CanonicalProfile {
        allowed_transports: cfg.transports.clone(),
        client_credentials: ClientCredentials {
            client_id,
            public_key: rec.public_key,
            auth_token,
        },
        dns_defaults: DnsConfig {
            mode: "custom".into(),
            primary_v4: cfg
                .dns_resolvers
                .first()
                .cloned()
                .unwrap_or_else(|| "1.1.1.1".into()),
            secondary_v4: cfg.dns_resolvers.get(1).cloned().unwrap_or_default(),
            primary_v6: String::new(),
            secondary_v6: String::new(),
        },
        exit_node_allowed: cfg.exit_node_enabled,
        expires_at: 0,
        issued_at: now,
        metadata: ProfileMetadata {
            fingerprint_sha256: String::new(),
            issuer: cfg.display_name.clone(),
            notes: format!("Generated for {name}"),
        },
        mtu: cfg.mtu,
        peer_identity: cfg.server_peer_id.clone(),
        profile_id: Uuid::new_v4().to_string(),
        profile_name: format!("{} ({name})", cfg.display_name),
        protocol_version: 1,
        relay_endpoints: Vec::new(),
        routing_policy: RoutingPolicy {
            full_tunnel: true,
            include_cidrs: vec!["0.0.0.0/0".into()],
            exclude_cidrs: Vec::new(),
        },
        server_endpoints: endpoints,
        server_pin,
        vpn_addresses: VpnAddresses {
            ipv4_cidr: rec.ipv4_cidr,
            ipv6_cidr: rec.ipv6_cidr,
        },
    };

    export_to_uri(&profile, password).map_err(|e| e.to_string())
}

fn ipv4_subnet_parts() -> Result<(Ipv4Addr, u32), String> {
    let (network, prefix) = DEFAULT_TUNNEL_SUBNET
        .split_once('/')
        .ok_or_else(|| "invalid default tunnel subnet".to_string())?;
    let network = network.parse::<Ipv4Addr>().map_err(|e| e.to_string())?;
    let prefix = prefix.parse::<u32>().map_err(|e| e.to_string())?;
    if !(1..=30).contains(&prefix) {
        return Err("default tunnel subnet has no usable client addresses".into());
    }
    Ok((network, prefix))
}

fn client_ipv4_cidr(host: u32) -> String {
    let (network, prefix) = ipv4_subnet_parts().expect("valid built-in tunnel subnet");
    let host_bits = 32 - prefix;
    let mask = u32::MAX << host_bits;
    let address = Ipv4Addr::from((u32::from(network) & mask) | host);
    format!("{address}/{prefix}")
}

fn read_server_pin() -> Result<String, String> {
    let pin = fs::read_to_string(SERVER_PIN_PATH)
        .map_err(|_| "Server certificate pin is unavailable; check `systemctl status upn-server` and re-run installation.".to_string())?;
    let pin = pin.trim();
    if pin.is_empty() {
        return Err("Server certificate pin is empty; check `systemctl status upn-server` and re-run installation.".into());
    }
    Ok(pin.to_string())
}

pub fn allocate_ipv4_host(clients: &[ClientRecord]) -> Result<u32, String> {
    let (network, prefix) = ipv4_subnet_parts()?;
    let host_bits = 32 - prefix;
    let mask = u32::MAX << host_bits;
    let network = u32::from(network) & mask;
    let mut used = std::collections::HashSet::new();
    for client in clients {
        if let Some((addr, _)) = client.ipv4_cidr.split_once('/') {
            if let Ok(ip) = addr.parse::<Ipv4Addr>() {
                let value = u32::from(ip);
                if value & mask == network {
                    used.insert(value & !mask);
                }
            }
        }
    }
    let last_host = (1u32 << host_bits) - 2;
    (2..=last_host)
        .find(|host| !used.contains(host))
        .ok_or_else(|| {
            "The 10.88.0.0/24 subnet has no free client host addresses left.".to_string()
        })
}

fn executable_exists(name: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(name).is_file()))
}

pub fn firewall_plan(backend: &str, tcp_ports: &[u16], udp_ports: &[u16]) -> Vec<Vec<String>> {
    match backend {
        "ufw" => {
            let mut plan = vec![vec!["ufw".into(), "allow".into(), "OpenSSH".into()]];
            plan.extend(
                tcp_ports
                    .iter()
                    .map(|p| vec!["ufw".into(), "allow".into(), format!("{p}/tcp")]),
            );
            plan.extend(
                udp_ports
                    .iter()
                    .map(|p| vec!["ufw".into(), "allow".into(), format!("{p}/udp")]),
            );
            plan
        }
        "firewalld" => {
            let mut plan: Vec<_> = tcp_ports
                .iter()
                .map(|p| {
                    vec![
                        "firewall-cmd".into(),
                        "--permanent".into(),
                        format!("--add-port={p}/tcp"),
                    ]
                })
                .chain(udp_ports.iter().map(|p| {
                    vec![
                        "firewall-cmd".into(),
                        "--permanent".into(),
                        format!("--add-port={p}/udp"),
                    ]
                }))
                .collect();
            plan.push(vec!["firewall-cmd".into(), "--reload".into()]);
            plan
        }
        "nft" => {
            let mut plan = vec![
                vec![
                    "nft".into(),
                    "delete".into(),
                    "table".into(),
                    "inet".into(),
                    "upn".into(),
                ],
                vec![
                    "nft".into(),
                    "add".into(),
                    "table".into(),
                    "inet".into(),
                    "upn".into(),
                ],
                vec![
                    "nft".into(),
                    "add".into(),
                    "chain".into(),
                    "inet".into(),
                    "upn".into(),
                    "input".into(),
                    "{".into(),
                    "type".into(),
                    "filter".into(),
                    "hook".into(),
                    "input".into(),
                    "priority".into(),
                    "0;".into(),
                    "policy".into(),
                    "accept;".into(),
                    "}".into(),
                ],
            ];
            let rule = |proto: &str, p: &u16| {
                vec![
                    "nft".to_string(),
                    "add".into(),
                    "rule".into(),
                    "inet".into(),
                    "upn".into(),
                    "input".into(),
                    proto.to_string(),
                    "dport".into(),
                    p.to_string(),
                    "accept".into(),
                ]
            };
            plan.extend(tcp_ports.iter().map(|p| rule("tcp", p)));
            plan.extend(udp_ports.iter().map(|p| rule("udp", p)));
            plan
        }
        _ => Vec::new(),
    }
}

fn detect_firewall_backend() -> Option<String> {
    if executable_exists("ufw")
        && Command::new("ufw")
            .arg("status")
            .output()
            .is_ok_and(|o| o.status.success())
    {
        return Some("ufw".into());
    }
    if executable_exists("firewall-cmd") {
        return Some("firewalld".into());
    }
    if executable_exists("nft") {
        return Some("nft".into());
    }
    None
}

fn run_firewall_command(args: &[String]) -> bool {
    let Some((program, rest)) = args.split_first() else {
        return false;
    };
    Command::new(program)
        .args(rest)
        .status()
        .is_ok_and(|s| s.success())
}

/// Applies the firewall plan and reports whether every rule was accepted by the
/// backend. A `false` result means the operator must open the ports manually.
fn apply_firewall(backend: &str, tcp_ports: &[u16], udp_ports: &[u16]) -> bool {
    let plan = firewall_plan(backend, tcp_ports, udp_ports);
    if plan.is_empty() {
        return false;
    }
    let mut applied = true;
    for (index, args) in plan.iter().enumerate() {
        // OpenSSH's named profile is optional; always fall back to opening SSH directly.
        if backend == "ufw" && index == 0 && !run_firewall_command(args) {
            if !run_firewall_command(&["ufw".into(), "allow".into(), "22/tcp".into()]) {
                applied = false;
            }
        } else if !run_firewall_command(args) {
            applied = false;
        }
    }
    if backend == "ufw" {
        if let Ok(status) = Command::new("ufw").arg("status").output() {
            let inactive = String::from_utf8_lossy(&status.stdout)
                .to_lowercase()
                .contains("inactive");
            if inactive
                && !Command::new("ufw")
                    .args(["--force", "enable"])
                    .status()
                    .is_ok_and(|s| s.success())
            {
                applied = false;
            }
        }
    }
    applied
}

fn obtain_server_pin(cfg: &ServerConfig) -> Result<String, String> {
    for _ in 0..40 {
        if let Ok(pin) = fs::read_to_string(SERVER_PIN_PATH) {
            let pin = pin.trim().to_string();
            if !pin.is_empty() {
                return Ok(pin);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    let output = Command::new("sh").args(["-c", &format!("openssl x509 -in '{}' -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64", cfg.tls_cert_path.replace('\'', "'\\''"))]).output();
    if let Ok(output) = output {
        if output.status.success() {
            let pin = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !pin.is_empty() {
                return Ok(pin);
            }
        }
    }
    Err("Could not obtain the server certificate pin. Check `systemctl status upn-server` and re-run `upn server install` after the service has generated its certificate.".into())
}

/// Wait for upnd to write the WebRTC DTLS fingerprint next to its certificate
/// (`/etc/upn/certs/webrtc.pin`). Every `upn://v2` profile pins this value.
fn obtain_webrtc_pin() -> Result<String, String> {
    for _ in 0..40 {
        if let Ok(pin) = fs::read_to_string(WEBRTC_PIN_PATH) {
            let pin = pin.trim().to_string();
            if !pin.is_empty() {
                return Ok(pin);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    Err("WebRTC pin file is unavailable; check `systemctl status upn-server`".into())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UninstallAction {
    StopService,
    DisableService,
    RemovePath(&'static str),
    DaemonReload,
    DeleteNftTable,
    RemoveUfwPort(u16, PortProto),
    RemoveUser,
    RemoveGroup,
}

pub fn uninstall_plan(
    purge: bool,
    backend: &str,
    tcp_ports: &[u16],
    udp_ports: &[u16],
) -> Vec<UninstallAction> {
    let mut actions = vec![
        UninstallAction::StopService,
        UninstallAction::DisableService,
        UninstallAction::RemovePath("/etc/systemd/system/upn-server.service"),
        UninstallAction::RemovePath("/lib/systemd/system/upn-server.service"),
        UninstallAction::DaemonReload,
        UninstallAction::RemovePath("/usr/local/bin/upnd"),
        UninstallAction::RemovePath("/usr/local/bin/upn"),
        UninstallAction::RemovePath("/etc/sysctl.d/99-upn-forward.conf"),
        UninstallAction::RemovePath("/etc/tmpfiles.d/upn.conf"),
        UninstallAction::RemovePath("/etc/modules-load.d/upn-tun.conf"),
        UninstallAction::DeleteNftTable,
    ];
    if backend == "ufw" {
        actions.extend(
            tcp_ports
                .iter()
                .map(|p| UninstallAction::RemoveUfwPort(*p, PortProto::Tcp)),
        );
        actions.extend(
            udp_ports
                .iter()
                .map(|p| UninstallAction::RemoveUfwPort(*p, PortProto::Udp)),
        );
    }
    if purge {
        actions.push(UninstallAction::RemovePath("/etc/upn"));
        actions.push(UninstallAction::RemoveUser);
        actions.push(UninstallAction::RemoveGroup);
    }
    actions
}

pub fn uninstall_server(purge: bool) {
    let record: serde_json::Value = fs::read_to_string(FIREWALL_LOG_PATH)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let backend = record.get("backend").and_then(|v| v.as_str()).unwrap_or("");
    let read_ports = |key: &str| -> Vec<u16> {
        record
            .get(key)
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_u64().and_then(|n| u16::try_from(n).ok()))
                    .collect()
            })
            .unwrap_or_default()
    };
    let ports = read_ports("ports");
    let udp_ports = read_ports("udp_ports");
    for action in uninstall_plan(purge, backend, &ports, &udp_ports) {
        let (description, result) = match action {
            UninstallAction::StopService => (
                "Stop upn-server",
                Command::new("systemctl")
                    .args(["stop", "upn-server"])
                    .status()
                    .map(|s| s.success()),
            ),
            UninstallAction::DisableService => (
                "Disable upn-server",
                Command::new("systemctl")
                    .args(["disable", "upn-server"])
                    .status()
                    .map(|s| s.success()),
            ),
            UninstallAction::RemovePath(path) => (
                path,
                if Path::new(path).is_dir() {
                    fs::remove_dir_all(path).map(|_| true)
                } else {
                    fs::remove_file(path).map(|_| true)
                },
            ),
            UninstallAction::DaemonReload => (
                "systemctl daemon-reload",
                Command::new("systemctl")
                    .args(["daemon-reload"])
                    .status()
                    .map(|s| s.success()),
            ),
            UninstallAction::DeleteNftTable => (
                "nft delete table inet upn",
                Command::new("nft")
                    .args(["delete", "table", "inet", "upn"])
                    .status()
                    .map(|s| s.success()),
            ),
            UninstallAction::RemoveUfwPort(port, proto) => (
                if proto == PortProto::Udp {
                    "ufw delete allow port/udp"
                } else {
                    "ufw delete allow port/tcp"
                },
                Command::new("ufw")
                    .args([
                        "--force",
                        "delete",
                        "allow",
                        &format!("{port}/{}", proto.suffix()),
                    ])
                    .status()
                    .map(|s| s.success()),
            ),
            UninstallAction::RemoveUser => (
                "Remove upn system user",
                Command::new("userdel")
                    .args(["-r", "upn"])
                    .status()
                    .map(|s| s.success()),
            ),
            UninstallAction::RemoveGroup => (
                "Remove upn group",
                Command::new("groupdel")
                    .arg("upn")
                    .status()
                    .map(|s| s.success()),
            ),
        };
        let outcome = match result {
            Ok(true) => "done",
            Ok(false) => "already absent or command returned non-zero",
            Err(e) if e.kind() == io::ErrorKind::NotFound => "already absent",
            Err(e) => {
                println!("{description}: failed: {e}");
                continue;
            }
        };
        println!("{description}: {outcome}");
    }
}

fn unsafe_euid() -> u32 {
    #[cfg(unix)]
    {
        let out = Command::new("id").arg("-u").output();
        if let Ok(o) = out {
            return String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse()
                .unwrap_or(1000);
        }
        1000
    }
    #[cfg(not(unix))]
    {
        1000
    }
}

#[cfg(test)]
mod tests {
    use super::{validate_ubuntu_or_debian, ClientRecord};
    use sha2::{Digest, Sha256};

    #[test]
    fn auth_token_hash_matches_go_server_expectation() {
        let token = "0123456789abcdef0123456789abcdef0123456789abcdef";
        let digest: String = Sha256::digest(token.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(digest.len(), 64);
        assert_eq!(
            digest,
            "34c26e154bab5ff544f29f8747a691d0fedd3b8a51655f27d0f585b1b2753970"
        );
    }

    #[test]
    // Deserialization remains supported for old files, though the Go server now rejects records without a token hash.
    fn legacy_client_record_without_token_hash_deserializes() {
        let legacy = r#"[{
            "client_id": "c1",
            "name": "client-1",
            "public_key": "pk-c1",
            "ipv4_cidr": "10.88.0.2/24",
            "ipv6_cidr": "fd88::2/64",
            "issued_at": 1,
            "expires_at": 0,
            "revoked": false
        }]"#;
        let records: Vec<ClientRecord> = serde_json::from_str(legacy).unwrap();
        assert_eq!(records.len(), 1);
        assert!(records[0].auth_token_sha256.is_empty());
    }

    #[test]
    fn allocator_uses_first_available_host_and_reuses_gaps() {
        let mut clients = vec![record("10.88.0.2/24"), record("10.88.0.4/24")];
        assert_eq!(super::allocate_ipv4_host(&clients).unwrap(), 3);
        clients.push(record("10.88.0.3/24"));
        assert_eq!(super::allocate_ipv4_host(&clients).unwrap(), 5);
    }

    #[test]
    fn allocator_reports_exhaustion() {
        let clients = (2..=254)
            .map(|host| record(&format!("10.88.0.{host}/24")))
            .collect::<Vec<_>>();
        assert!(super::allocate_ipv4_host(&clients)
            .unwrap_err()
            .contains("no free client host"));
    }

    fn record(ipv4_cidr: &str) -> ClientRecord {
        ClientRecord {
            client_id: String::new(),
            name: String::new(),
            public_key: String::new(),
            auth_token_sha256: String::new(),
            credential_key: String::new(),
            ipv4_cidr: ipv4_cidr.into(),
            ipv6_cidr: String::new(),
            issued_at: 0,
            expires_at: 0,
            revoked: false,
        }
    }

    #[test]
    fn firewall_plans_are_backend_specific() {
        let ufw = super::firewall_plan("ufw", &[443, 8443], &[]);
        assert_eq!(ufw[0], vec!["ufw", "allow", "OpenSSH"]);
        assert!(ufw.iter().any(|cmd| cmd == &["ufw", "allow", "443/tcp"]));
        let nft = super::firewall_plan("nft", &[443], &[]);
        assert!(nft.iter().any(|cmd| cmd.iter().any(|arg| arg == "delete")));
        assert_eq!(
            super::firewall_plan("none", &[443], &[]),
            Vec::<Vec<String>>::new()
        );
    }

    #[test]
    fn firewall_plans_open_webrtc_udp_ports() {
        let ufw = super::firewall_plan("ufw", &[], &[3478, 8443, 2053]);
        assert_eq!(ufw[0], vec!["ufw", "allow", "OpenSSH"]);
        assert!(ufw.iter().any(|cmd| cmd == &["ufw", "allow", "3478/udp"]));
        assert!(ufw.iter().any(|cmd| cmd == &["ufw", "allow", "8443/udp"]));
        assert!(ufw.iter().any(|cmd| cmd == &["ufw", "allow", "2053/udp"]));
        assert!(!ufw
            .iter()
            .any(|cmd| cmd.iter().any(|a| a.ends_with("/tcp") && a != "22/tcp")));

        let fwd = super::firewall_plan("firewalld", &[], &[3478]);
        assert!(fwd
            .iter()
            .any(|cmd| cmd == &["firewall-cmd", "--permanent", "--add-port=3478/udp"]));
        assert_eq!(fwd.last().unwrap(), &vec!["firewall-cmd", "--reload"]);

        let nft = super::firewall_plan("nft", &[], &[3478, 8443, 2053]);
        for port in ["3478", "8443", "2053"] {
            assert!(nft.iter().any(|cmd| {
                cmd.windows(4)
                    .any(|w| w == ["udp", "dport", port, "accept"])
            }));
        }
    }

    #[test]
    fn alternate_udp_port_defaults_and_list_parsing() {
        // Default policy (M7): 3478 is the primary, 8443 and 2053 are the
        // alternates offered by the installer.
        assert_eq!(super::DEFAULT_WEBRTC_PORT, 3478);
        assert_eq!(super::DEFAULT_WEBRTC_ALT_PORTS, [8443, 2053]);
        assert_eq!(
            super::parse_udp_port_list("8443,2053").unwrap(),
            Some(vec![8443, 2053])
        );
        assert_eq!(
            super::parse_udp_port_list(" 8443 , 2053 ").unwrap(),
            Some(vec![8443, 2053])
        );
        assert_eq!(
            super::parse_udp_port_list("8443 2053").unwrap(),
            Some(vec![8443, 2053])
        );
        assert_eq!(
            super::parse_udp_port_list("9443").unwrap(),
            Some(vec![9443])
        );
        for skip in ["", "  ", "none", "NONE", "-", "0"] {
            assert_eq!(super::parse_udp_port_list(skip).unwrap(), None);
        }
        assert!(super::parse_udp_port_list("8443,abc").is_err());
        assert!(super::parse_udp_port_list("8443,8443").is_err());
        assert!(super::parse_udp_port_list("8443,0").is_err());
        assert!(super::parse_udp_port_list("70000").is_err());
    }

    #[test]
    fn uninstall_plan_is_idempotent_and_purge_is_scoped() {
        let normal = super::uninstall_plan(false, "ufw", &[443], &[3478]);
        assert!(normal.contains(&super::UninstallAction::RemoveUfwPort(
            443,
            super::PortProto::Tcp
        )));
        assert!(normal.contains(&super::UninstallAction::RemoveUfwPort(
            3478,
            super::PortProto::Udp
        )));
        assert!(!normal.contains(&super::UninstallAction::RemovePath("/etc/upn")));
        let purge = super::uninstall_plan(true, "nft", &[], &[]);
        assert!(purge.contains(&super::UninstallAction::RemovePath("/etc/upn")));
        assert!(purge.contains(&super::UninstallAction::RemoveUser));
    }

    #[test]
    fn server_config_m4_fields_round_trip_and_legacy_config_still_loads() {
        let legacy = r#"{
            "display_name": "UPN Gateway",
            "public_endpoint": "203.0.113.5",
            "network_interface": "eth0",
            "role": "gateway",
            "transports": ["wss", "tcp_tls"],
            "quic_port": null,
            "tcp_tls_port": 8443,
            "ws_port": 443,
            "relay_port": null,
            "domain": "203.0.113.5",
            "tls_cert_path": "/etc/upn/certs/fullchain.pem",
            "tls_key_path": "/etc/upn/certs/privkey.pem",
            "ipv4_subnet": "10.88.0.0/24",
            "ipv6_subnet": "fd88::/64",
            "dns_resolvers": ["1.1.1.1"],
            "mtu": 1380,
            "max_peers": 250,
            "exit_node_enabled": true,
            "admin_identity": "admin",
            "server_peer_id": "peer-1"
        }"#;
        let cfg: super::ServerConfig = serde_json::from_str(legacy).unwrap();
        assert!(cfg.webrtc_port.is_none());
        assert!(cfg.webrtc_alt_ports.is_empty());
        assert_eq!(cfg.ws_port, Some(443));
        // Legacy configs keep the v1 enrollment path.
        assert!(!super::uses_webrtc_enrollment(&cfg));

        let v2 = r#"{
            "display_name": "UPN Gateway",
            "public_endpoint": "203.0.113.5",
            "network_interface": "eth0",
            "role": "gateway",
            "transports": ["webrtc-direct"],
            "quic_port": null,
            "tcp_tls_port": null,
            "ws_port": null,
            "relay_port": null,
            "webrtc_port": 3478,
            "webrtc_alt_ports": [8443, 2053],
            "webrtc_dtls_cert_path": "/etc/upn/certs/webrtc_dtls_cert.pem",
            "webrtc_dtls_key_path": "/etc/upn/certs/webrtc_dtls_key.pem",
            "domain": "203.0.113.5",
            "tls_cert_path": "/etc/upn/certs/fullchain.pem",
            "tls_key_path": "/etc/upn/certs/privkey.pem",
            "ipv4_subnet": "10.88.0.0/24",
            "ipv6_subnet": "fd88::/64",
            "dns_resolvers": ["1.1.1.1", "9.9.9.9"],
            "mtu": 1100,
            "max_peers": 250,
            "exit_node_enabled": true,
            "admin_identity": "admin",
            "server_peer_id": "peer-1"
        }"#;
        let cfg: super::ServerConfig = serde_json::from_str(v2).unwrap();
        assert_eq!(cfg.webrtc_port, Some(3478));
        assert_eq!(cfg.webrtc_alt_ports, vec![8443, 2053]);
        assert_eq!(cfg.mtu, 1100);
        assert!(cfg.ws_port.is_none() && cfg.tcp_tls_port.is_none());
        assert!(super::uses_webrtc_enrollment(&cfg));
        // Round-trip keeps the Go core's field names.
        let json = serde_json::to_value(&cfg).unwrap();
        assert_eq!(json["webrtc_port"], 3478);
        assert_eq!(json["webrtc_alt_ports"][0], 8443);
        assert_eq!(json["webrtc_alt_ports"][1], 2053);
        assert_eq!(json["mtu"], 1100);
        assert!(json.get("ws_port").is_some());
    }

    #[test]
    fn client_record_with_credential_key_round_trips() {
        let raw = r#"[{
            "client_id": "c1",
            "name": "client-1",
            "public_key": "pk-c1",
            "auth_token_sha256": "aa",
            "credential_key": "bb",
            "ipv4_cidr": "10.88.0.2/24",
            "ipv6_cidr": "fd88::2/64",
            "issued_at": 1,
            "expires_at": 0,
            "revoked": false
        }]"#;
        let records: Vec<ClientRecord> = serde_json::from_str(raw).unwrap();
        assert_eq!(records[0].credential_key, "bb");
        let legacy = serde_json::to_value(&record("10.88.0.3/24")).unwrap();
        assert!(legacy.get("credential_key").is_none());
    }

    #[test]
    fn rejects_unsupported_os() {
        let al = "NAME=\"Amazon Linux\"\nID=\"amzn\"\nVERSION_ID=\"2023\"\n";
        assert!(validate_ubuntu_or_debian(al).is_err());

        let ub = "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n";
        assert_eq!(
            validate_ubuntu_or_debian(ub).unwrap(),
            ("ubuntu".into(), "24.04".into())
        );

        let deb = "NAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID=\"12\"\n";
        assert_eq!(
            validate_ubuntu_or_debian(deb).unwrap(),
            ("debian".into(), "12".into())
        );
    }

    #[test]
    fn group_database_lookup_matches_exact_group_name() {
        let groups = "root:x:0:\nupn:x:995:\nupn-backup:x:996:\n";
        assert_eq!(super::parse_group_gid(groups, "upn"), Some(995));
        assert_eq!(super::parse_group_gid(groups, "upn-backup"), Some(996));
        assert_eq!(super::parse_group_gid(groups, "missing"), None);
        assert_eq!(super::parse_group_gid("upn:x:not-a-gid:\n", "upn"), None);
    }

    #[test]
    fn server_unit_allows_the_tun_device_by_path_and_major_minor() {
        // tun is a misc device (10:200), and misc devices are not listed by
        // name in /proc/devices. DeviceAllow=char-net-tun was silently dropped,
        // and DevicePolicy=closed then made open("/dev/net/tun") fail with
        // EPERM. The unit must allow the node and its /dev/char/10:200 alias.
        let unit = include_str!("../../../server/service/upn-server.service");
        let directives: Vec<&str> = unit
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("DeviceAllow="))
            .collect();
        assert!(unit.contains("DevicePolicy=closed"));
        assert!(directives.contains(&"DeviceAllow=/dev/net/tun rw"));
        assert!(directives.contains(&"DeviceAllow=/dev/char/10:200 rw"));
        assert!(!directives
            .iter()
            .any(|line| line.starts_with("DeviceAllow=char-")));
        assert!(unit.contains("Wants=modprobe@tun.service"));
        assert!(unit.contains("After=modprobe@tun.service"));
    }

    #[cfg(unix)]
    mod unix_ownership {
        use std::fs;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::path::PathBuf;

        fn running_as_root() -> bool {
            // /proc/self is owned by the effective uid on Linux.
            fs::metadata("/proc/self")
                .map(|meta| meta.uid() == 0)
                .unwrap_or(false)
        }

        fn temp_dir(name: &str) -> PathBuf {
            let dir = std::env::temp_dir().join(format!("upn-{name}-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&dir).unwrap();
            dir
        }

        #[test]
        fn server_directories_are_group_traversable_and_certs_group_writable() {
            let base = temp_dir("layout");
            super::super::prepare_server_directories(&base).unwrap();
            let state_mode = fs::metadata(&base).unwrap().permissions().mode() & 0o777;
            let certs_mode = fs::metadata(base.join("certs"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(state_mode, 0o750);
            assert_eq!(certs_mode, 0o770);
            // Running it again on an existing tree must keep the same layout.
            super::super::prepare_server_directories(&base).unwrap();
            assert_eq!(
                fs::metadata(base.join("certs"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o770
            );
            // On a host that has the upn group (for example a real server),
            // running as root must also hand both directories to root:<upn>.
            if running_as_root() {
                if let Some(gid) = super::super::upn_group_gid() {
                    for path in [&base, &base.join("certs")] {
                        let meta = fs::metadata(path).unwrap();
                        assert_eq!(meta.uid(), 0);
                        assert_eq!(meta.gid(), gid);
                    }
                }
            }
            let _ = fs::remove_dir_all(&base);
        }

        #[test]
        fn restrict_path_applies_mode_and_ownership() {
            let dir = temp_dir("restrict");
            let file = dir.join("server.json");
            fs::write(&file, "{}").unwrap();
            let before = fs::metadata(&file).unwrap();
            // Chowning to the current owner succeeds for unprivileged test
            // runners too, so this exercises the chown call without root.
            super::super::restrict_path(&file, 0o640, before.uid(), Some(before.gid())).unwrap();
            let after = fs::metadata(&file).unwrap();
            assert_eq!(after.permissions().mode() & 0o777, 0o640);
            assert_eq!(after.uid(), before.uid());
            assert_eq!(after.gid(), before.gid());
            // As root with the upn group present, the wizard's call must move
            // the file to root:<upn gid>, not leave it at root:root.
            if running_as_root() {
                if let Some(gid) = super::super::upn_group_gid() {
                    super::super::restrict_path(&file, 0o640, 0, Some(gid)).unwrap();
                    let meta = fs::metadata(&file).unwrap();
                    assert_eq!((meta.uid(), meta.gid()), (0, gid));
                    assert_eq!(meta.permissions().mode() & 0o777, 0o640);
                }
            }
            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn restrict_path_still_restricts_mode_when_group_is_unknown() {
            let dir = temp_dir("nogroup");
            let file = dir.join("server.pin");
            fs::write(&file, "pin").unwrap();
            super::super::restrict_path(&file, 0o640, 0, None).unwrap();
            let after = fs::metadata(&file).unwrap();
            assert_eq!(after.permissions().mode() & 0o777, 0o640);
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
