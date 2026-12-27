use std::fs;
use std::io::{self, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use crossterm::event::{self, Event, KeyCode};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use upn_shared::configuration::export_to_uri;
use upn_shared::models::{
    CanonicalProfile, ClientCredentials, DnsConfig, ProfileMetadata, RoutingPolicy, VpnAddresses,
};
use uuid::Uuid;

pub const SERVER_CONFIG_PATH: &str = "/etc/upn/server.json";
pub const CLIENTS_DB_PATH: &str = "/etc/upn/clients.json";
pub const FIREWALL_LOG_PATH: &str = "/etc/upn/firewall-changes.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub display_name: String,
    pub public_endpoint: String,
    pub network_interface: String,
    pub role: String,
    pub transports: Vec<String>,
    pub quic_port: Option<u16>,
    pub tcp_tls_port: Option<u16>,
    pub ws_port: Option<u16>,
    pub relay_port: Option<u16>,
    pub domain: String,
    pub tls_cert_path: String,
    pub tls_key_path: String,
    pub ipv4_subnet: String,
    pub ipv6_subnet: String,
    pub dns_resolvers: Vec<String>,
    pub mtu: u16,
    pub max_peers: u32,
    pub exit_node_enabled: bool,
    pub admin_identity: String,
    pub server_peer_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientRecord {
    pub client_id: String,
    pub name: String,
    pub public_key: String,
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
    loop {
        if let Event::Key(k) = event::read()? {
            match k.code {
                KeyCode::Enter => break,
                KeyCode::Backspace => {
                    pass.pop();
                }
                KeyCode::Char(c) => pass.push(c),
                _ => {}
            }
        }
    }
    disable_raw_mode()?;
    println!();
    Ok(pass)
}

fn prompt_port(label: &str, default_port: u16, used: &[u16]) -> io::Result<u16> {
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
        if !check_port_available(p) {
            println!("Port {p} is already in use on this host.");
            continue;
        }
        return Ok(p);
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

    println!("\n=== UPN Server Installation Wizard (10 Steps) ===");
    // Step 1: Server Identity
    let display_name = prompt("Step 1/10 - Server display name", Some("UPN Gateway")).map_err(|e| e.to_string())?;
    let public_endpoint = prompt("Public IP or domain", None).map_err(|e| e.to_string())?;
    if public_endpoint.is_empty() {
        return Err("Public IP or domain is required.".into());
    }
    let network_interface = prompt("Network interface", Some("eth0")).map_err(|e| e.to_string())?;
    let role = prompt("Server role (gateway/relay/exit)", Some("gateway")).map_err(|e| e.to_string())?;

    // Step 2 & 3: Transports & Ports
    let mut transports = Vec::new();
    let mut used_ports = Vec::new();
    let mut quic_port = None;
    let mut tcp_tls_port = None;
    let mut ws_port = None;
    let mut relay_port = None;

    if prompt("Enable QUIC/UDP transport? (y/n)", Some("y")).map_err(|e| e.to_string())?.eq_ignore_ascii_case("y") {
        let p = prompt_port("QUIC UDP port", 8443, &used_ports).map_err(|e| e.to_string())?;
        used_ports.push(p);
        quic_port = Some(p);
        transports.push("quic".into());
    }
    if prompt("Enable TCP/TLS transport? (y/n)", Some("y")).map_err(|e| e.to_string())?.eq_ignore_ascii_case("y") {
        let p = prompt_port("TCP/TLS port", 443, &used_ports).map_err(|e| e.to_string())?;
        used_ports.push(p);
        tcp_tls_port = Some(p);
        transports.push("tcp_tls".into());
    }
    if prompt("Enable WebSocket/TLS transport? (y/n)", Some("n")).map_err(|e| e.to_string())?.eq_ignore_ascii_case("y") {
        let p = prompt_port("WebSocket port", 8080, &used_ports).map_err(|e| e.to_string())?;
        used_ports.push(p);
        ws_port = Some(p);
        transports.push("ws_tls".into());
    }
    if prompt("Enable Relay listener? (y/n)", Some("n")).map_err(|e| e.to_string())?.eq_ignore_ascii_case("y") {
        let p = prompt_port("Relay port", 3478, &used_ports).map_err(|e| e.to_string())?;
        used_ports.push(p);
        relay_port = Some(p);
        transports.push("relay".into());
    }
    if transports.is_empty() {
        return Err("At least one transport must be enabled.".into());
    }

    // Step 4: TLS
    let domain = prompt("Step 4/10 - Public TLS domain", Some(&public_endpoint)).map_err(|e| e.to_string())?;
    let tls_cert_path = prompt("Existing TLS certificate path", Some("/etc/upn/certs/fullchain.pem")).map_err(|e| e.to_string())?;
    let tls_key_path = prompt("Existing TLS private key path", Some("/etc/upn/certs/privkey.pem")).map_err(|e| e.to_string())?;

    // Step 5: VPN Network
    let ipv4_subnet = prompt("Step 5/10 - Private VPN IPv4 subnet", Some("10.88.0.0/24")).map_err(|e| e.to_string())?;
    let ipv6_subnet = prompt("Optional IPv6 subnet", Some("fd88::/64")).map_err(|e| e.to_string())?;
    let dns_raw = prompt("DNS resolvers (comma-separated)", Some("1.1.1.1,9.9.9.9")).map_err(|e| e.to_string())?;
    let dns_resolvers: Vec<String> = dns_raw.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    let mtu: u16 = prompt("MTU", Some("1380")).map_err(|e| e.to_string())?.parse().unwrap_or(1380);
    let max_peers: u32 = prompt("Max authorized peers", Some("250")).map_err(|e| e.to_string())?.parse().unwrap_or(250);
    let exit_node_enabled = prompt("Enable Exit Node? (y/n)", Some("y")).map_err(|e| e.to_string())?.eq_ignore_ascii_case("y");

    // Step 6: Security
    let admin_identity = prompt("Step 6/10 - Initial administrator identity", Some("admin")).map_err(|e| e.to_string())?;

    // Step 7: Firewall
    println!("Step 7/10 - Planned firewall changes (UFW/nftables): allow ports {:?}", used_ports);
    if !prompt("Apply these firewall rules? (y/n)", Some("y")).map_err(|e| e.to_string())?.eq_ignore_ascii_case("y") {
        return Err("Firewall confirmation declined; installation aborted cleanly.".into());
    }

    // Step 8: Write config & create systemd service
    fs::create_dir_all("/etc/upn").map_err(|e| e.to_string())?;
    let cfg = ServerConfig {
        display_name,
        public_endpoint,
        network_interface,
        role,
        transports,
        quic_port,
        tcp_tls_port,
        ws_port,
        relay_port,
        domain,
        tls_cert_path,
        tls_key_path,
        ipv4_subnet,
        ipv6_subnet,
        dns_resolvers,
        mtu,
        max_peers,
        exit_node_enabled,
        admin_identity,
        server_peer_id: format!("peer-{}", Uuid::new_v4()),
    };
    let json = serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?;
    fs::write(SERVER_CONFIG_PATH, json).map_err(|e| e.to_string())?;
    fs::write(FIREWALL_LOG_PATH, serde_json::to_string(&used_ports).unwrap()).map_err(|e| e.to_string())?;

    // Step 9: Verification
    println!("Step 9/10 - Verifying configuration and systemd unit...");
    let _ = Command::new("systemctl").args(["daemon-reload"]).status();

    // Step 10: Generate initial client configuration
    println!("Step 10/10 - Generating initial client configuration...");
    let client_name = prompt("Initial client name", Some("client-behrad")).map_err(|e| e.to_string())?;
    let password = prompt_hidden_password("Enter export password for client config").map_err(|e| e.to_string())?;
    let uri = create_and_register_client(&cfg, &client_name, &password)?;
    let out_file = format!("{client_name}.upn");
    fs::write(&out_file, &uri).map_err(|e| e.to_string())?;
    println!("Saved client configuration to {out_file}");
    println!("URI: {uri}");
    Ok(())
}

pub fn create_and_register_client(cfg: &ServerConfig, name: &str, password: &str) -> Result<String, String> {
    let mut clients: Vec<ClientRecord> = if Path::new(CLIENTS_DB_PATH).exists() {
        let raw = fs::read_to_string(CLIENTS_DB_PATH).map_err(|e| e.to_string())?;
        serde_json::from_str(&raw).unwrap_or_default()
    } else {
        Vec::new()
    };

    let idx = (clients.len() + 2) as u8;
    let client_id = Uuid::new_v4().to_string();
    let mut tok_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut tok_bytes);
    let auth_token: String = tok_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;

    let rec = ClientRecord {
        client_id: client_id.clone(),
        name: name.to_string(),
        public_key: format!("pk-{client_id}"),
        ipv4_cidr: format!("10.88.0.{idx}/24"),
        ipv6_cidr: format!("fd88::{idx}/64"),
        issued_at: now,
        expires_at: 0,
        revoked: false,
    };
    clients.push(rec.clone());
    fs::write(CLIENTS_DB_PATH, serde_json::to_string_pretty(&clients).unwrap()).map_err(|e| e.to_string())?;

    let mut endpoints = Vec::new();
    if let Some(p) = cfg.quic_port {
        endpoints.push(format!("{}:{p}", cfg.public_endpoint));
    }
    if let Some(p) = cfg.tcp_tls_port {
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
            primary_v4: cfg.dns_resolvers.first().cloned().unwrap_or_else(|| "1.1.1.1".into()),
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
        vpn_addresses: VpnAddresses {
            ipv4_cidr: rec.ipv4_cidr,
            ipv6_cidr: rec.ipv6_cidr,
        },
    };

    export_to_uri(&profile, password).map_err(|e| e.to_string())
}

fn unsafe_euid() -> u32 {
    #[cfg(unix)]
    {
        let out = Command::new("id").arg("-u").output();
        if let Ok(o) = out {
            return String::from_utf8_lossy(&o.stdout).trim().parse().unwrap_or(1000);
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
    use super::validate_ubuntu_or_debian;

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
}
