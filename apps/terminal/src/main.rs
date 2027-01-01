mod app;
mod server_mgmt;
mod ui;

use std::io;
use std::process::Command;
use std::time::Duration;

use clap::{Parser, Subcommand};
use crossterm::event::{self, Event, KeyCode};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use upn_shared::configuration::{is_upn_uri, is_v2_uri, validate_v2_uri};
use upn_shared::ipc::IpcClient;

use crate::app::{InputMode, TuiApp, TuiTab};
use crate::server_mgmt::{
    create_and_register_client, prompt_hidden_password, run_install_wizard, save_clients,
    ClientRecord, ServerConfig, CLIENTS_DB_PATH, SERVER_CONFIG_PATH,
};

#[derive(Parser)]
#[command(
    name = "upn",
    version = upn_shared::display_version(),
    about = "UPN — Ultimate Private Network CLI & TUI"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Open Windows graphical interface
    Gui,
    /// Print real connection status
    Status,
    /// Connect using the selected profile
    Connect {
        #[arg(long)]
        proxy_env: bool,
    },
    /// Disconnect safely
    Disconnect,
    /// List available configurations
    Profiles,
    /// Import a UPN configuration (upn://v2/... or a .upn file containing one)
    Import { configuration: String },
    /// Run network diagnostics
    Diagnose,
    /// Show the learned server endpoints for the current network
    Endpoints,
    /// Force one server endpoint (a port such as 8443, a host, or host:port); "auto" clears it
    EndpointLock { value: Option<String> },
    /// Show or set the DTLS ClientHello mimicry profile: auto, chrome, firefox or off
    ClientHello { value: Option<String> },
    /// Print application and Core versions
    Version,
    /// Server administration commands
    Server {
        #[command(subcommand)]
        action: ServerCommands,
    },
}

#[derive(Subcommand)]
enum ServerCommands {
    /// Start the interactive Ubuntu/Debian server installation wizard
    Install,
    /// Show server status
    Status,
    /// List authorized client devices
    Clients,
    /// Create a new client profile
    AddClient { name: String },
    /// Revoke an existing client
    RevokeClient { client_id: String },
    /// Safely uninstall the server application
    Uninstall {
        #[arg(long)]
        purge: bool,
    },
    /// Download the latest release installer and checksums, verify them and update the server in place
    #[command(alias = "upgrade")]
    Update {
        /// Release tag to install instead of the latest release (e.g. v1.0)
        #[arg(long, value_name = "TAG")]
        version: Option<String>,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let ipc = IpcClient::default_paths();

    match cli.command {
        None => {
            if let Err(e) = run_tui(ipc).await {
                eprintln!("TUI error: {e}");
                std::process::exit(1);
            }
        }
        Some(Commands::Gui) => {
            let status = Command::new("upn-desktop").spawn();
            if let Err(e) = status {
                eprintln!("Failed to launch upn-desktop: {e}");
                std::process::exit(1);
            }
        }
        Some(Commands::Status) => match ipc.get_status().await {
            Ok(st) => println!("{}", serde_json::to_string_pretty(&st).unwrap()),
            Err(e) => {
                eprintln!("Error: {e}");
                std::process::exit(1);
            }
        },
        Some(Commands::Connect { proxy_env }) => match ipc.connect(None).await {
            Ok(st) => {
                println!("Connection initiated: {:?}", st.state);
                if proxy_env {
                    match ipc.get_status().await {
                        Ok(status) if !status.local_proxy_addr.trim().is_empty() => {
                            let proxy = format!("socks5h://{}", status.local_proxy_addr);
                            println!("export ALL_PROXY='{proxy}'");
                            println!("export HTTP_PROXY='{proxy}'");
                            println!("export HTTPS_PROXY='{proxy}'");
                            println!("# These exports apply to the current shell only.");
                        }
                        Ok(_) => {
                            eprintln!(
                                "Cannot print proxy environment: local proxy address is empty."
                            );
                            std::process::exit(1);
                        }
                        Err(e) => {
                            eprintln!("Connected, but could not fetch proxy status: {e}");
                            std::process::exit(1);
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("Connect failed: {e}");
                std::process::exit(1);
            }
        },
        Some(Commands::Disconnect) => match ipc.disconnect().await {
            Ok(st) => println!("Disconnected: {:?}", st.state),
            Err(e) => {
                eprintln!("Disconnect failed: {e}");
                std::process::exit(1);
            }
        },
        Some(Commands::Profiles) => match ipc.list_profiles().await {
            Ok(list) => {
                for p in list {
                    let mark = if p.active { "*" } else { " " };
                    let format = "v2/webrtc";
                    println!(
                        "[{mark}] {} ({}) — {format} — sha256:{}",
                        p.profile_name, p.profile_id, p.fingerprint_sha256
                    );
                }
            }
            Err(e) => {
                eprintln!("Error: {e}");
                std::process::exit(1);
            }
        },
        Some(Commands::Import { configuration }) => {
            // Only `upn://v2/` URIs exist since M8. The Go core decrypts the
            // URI, checks the Ed25519 signature and stores the profile; the
            // old local v1 importer (Argon2id + XChaCha20) was removed.
            let candidate = if is_upn_uri(&configuration) {
                configuration.trim().to_string()
            } else {
                std::fs::read_to_string(&configuration)
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default()
            };
            if let Err(e) = validate_v2_uri(&candidate) {
                eprintln!("Import failed: {e}");
                std::process::exit(1);
            }
            let password = match prompt_hidden_password("Configuration password") {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("Password input failed: {e}");
                    std::process::exit(1);
                }
            };
            match ipc.import_profile_uri(&candidate, &password).await {
                Ok(sum) => println!(
                    "Imported '{}' (WebRTC v2, sha256: {})",
                    sum.profile_name, sum.fingerprint_sha256
                ),
                Err(e) => {
                    eprintln!("Core import failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some(Commands::Diagnose) => match ipc.run_diagnostics().await {
            Ok(checks) => {
                for c in checks {
                    println!(
                        "[{}] {} — {} ({} ms)",
                        if c.passed { "PASS" } else { "FAIL" },
                        c.name,
                        c.detail,
                        c.latency_ms
                    );
                }
            }
            Err(e) => {
                eprintln!("Diagnostics failed: {e}");
                std::process::exit(1);
            }
        },
        Some(Commands::Endpoints) => match ipc.get_endpoint_memory().await {
            Ok(mem) => match serde_json::to_string_pretty(&mem) {
                Ok(s) => println!("{s}"),
                Err(e) => {
                    eprintln!("Endpoint memory unavailable: {e}");
                    std::process::exit(1);
                }
            },
            Err(e) => {
                eprintln!("Endpoint memory unavailable: {e}");
                std::process::exit(1);
            }
        },
        Some(Commands::EndpointLock { value }) => {
            let res = match value {
                Some(v) => ipc.set_endpoint_lock(&v).await,
                None => ipc.get_endpoint_memory().await,
            };
            match res {
                Ok(mem) => {
                    if mem.lock.is_empty() {
                        println!("Endpoint lock: automatic ordering");
                    } else {
                        println!("Endpoint lock: {}", mem.lock);
                    }
                    match serde_json::to_string_pretty(&mem) {
                        Ok(s) => println!("{s}"),
                        Err(e) => {
                            eprintln!("Endpoint lock failed: {e}");
                            std::process::exit(1);
                        }
                    }
                }
                Err(e) => {
                    eprintln!("Endpoint lock failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some(Commands::ClientHello { value }) => {
            let res = match value {
                Some(v) => ipc.set_clienthello(&v).await,
                None => ipc.get_clienthello().await,
            };
            match res {
                Ok(state) => {
                    println!("ClientHello profile: {}", state.clienthello);
                    println!("Available profiles: {}", state.profiles.join(", "));
                }
                Err(e) => {
                    eprintln!("ClientHello profile failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some(Commands::Version) => {
            println!("upn CLI/TUI: {}", upn_shared::display_version());
            match ipc.get_core_version().await {
                Ok(v) => println!(
                    "upnd Core: {} (protocol v{}, {}, {}/{})",
                    v.core_version, v.protocol_version, v.go_version, v.os, v.arch
                ),
                Err(_) => println!("upnd Core: not running"),
            }
        }
        Some(Commands::Server { action }) => handle_server_command(action),
    }
}

fn handle_server_command(action: ServerCommands) {
    match action {
        ServerCommands::Install => {
            if let Err(e) = run_install_wizard() {
                eprintln!("Server installation failed: {e}");
                std::process::exit(1);
            }
        }
        ServerCommands::Status => match std::fs::read_to_string(SERVER_CONFIG_PATH) {
            Ok(raw) => {
                println!("{raw}");
                if let Ok(pin) = std::fs::read_to_string(server_mgmt::WEBRTC_PIN_PATH) {
                    if !pin.trim().is_empty() {
                        println!("WebRTC DTLS fingerprint: {}", pin.trim());
                    }
                }
                if let Ok(pubkey) = std::fs::read_to_string(server_mgmt::WEBRTC_IDENTITY_PUB_PATH) {
                    if !pubkey.trim().is_empty() {
                        println!("Profile signing identity (Ed25519): {}", pubkey.trim());
                    }
                }
            }
            Err(e) => {
                eprintln!("UPN server is not installed ({e})");
                std::process::exit(1);
            }
        },
        ServerCommands::Clients => {
            let clients: Vec<ClientRecord> = std::fs::read_to_string(CLIENTS_DB_PATH)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            for c in clients {
                println!(
                    "{} | {} | {} | webrtc={} | revoked={}",
                    c.client_id,
                    c.name,
                    c.ipv4_cidr,
                    !c.credential_key.is_empty(),
                    c.revoked
                );
            }
        }
        ServerCommands::AddClient { name } => {
            let Ok(raw) = std::fs::read_to_string(SERVER_CONFIG_PATH) else {
                eprintln!("Server not installed.");
                std::process::exit(1);
            };
            let cfg: ServerConfig = serde_json::from_str(&raw).expect("valid server config");
            let password = prompt_hidden_password("Export password").expect("password");
            match create_and_register_client(&cfg, &name, &password) {
                Ok(uri) => println!("{uri}"),
                Err(e) => {
                    eprintln!("Failed to add client: {e}");
                    std::process::exit(1);
                }
            }
        }
        ServerCommands::RevokeClient { client_id } => {
            let mut clients: Vec<ClientRecord> = std::fs::read_to_string(CLIENTS_DB_PATH)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            let mut found = false;
            for c in &mut clients {
                if c.client_id == client_id {
                    c.revoked = true;
                    found = true;
                }
            }
            if !found {
                eprintln!("Client {client_id} not found.");
                std::process::exit(1);
            }
            if let Err(e) = save_clients(&clients) {
                eprintln!("Failed to update the client database: {e}");
                std::process::exit(1);
            }
            println!("Revoked client {client_id}");
        }
        ServerCommands::Uninstall { purge } => server_mgmt::uninstall_server(purge),
        ServerCommands::Update { version } => {
            if let Err(e) = server_mgmt::run_server_update(version.as_deref()) {
                eprintln!("Server update failed: {e}");
                std::process::exit(1);
            }
        }
    }
}

async fn run_tui(ipc: IpcClient) -> io::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = TuiApp::new();

    let res = tui_loop(&mut terminal, &mut app, &ipc).await;

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    res
}

async fn tui_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut TuiApp,
    ipc: &IpcClient,
) -> io::Result<()> {
    loop {
        if let Ok(st) = ipc.get_status().await {
            app.status = st;
        }
        if let Ok(mt) = ipc.get_metrics().await {
            app.metrics = mt;
        }
        if let Ok(stats) = ipc.get_stats().await {
            app.stats = stats;
        }
        if let Ok(pr) = ipc.list_profiles().await {
            app.profiles = pr;
        }
        if let Ok(dn) = ipc.get_dns().await {
            app.dns = dn;
        }
        if let Ok(ds) = ipc.get_smarttun().await {
            app.smarttun = ds;
        }

        terminal.draw(|f| ui::draw(f, app))?;

        if event::poll(Duration::from_millis(250))? {
            if let Event::Key(k) = event::read()? {
                match app.input_mode {
                    InputMode::ImportUri => match k.code {
                        KeyCode::Esc => app.input_mode = InputMode::Normal,
                        KeyCode::Enter => app.input_mode = InputMode::ImportPassword,
                        KeyCode::Backspace => {
                            app.uri_buf.pop();
                        }
                        KeyCode::Char(c) => app.uri_buf.push(c),
                        _ => {}
                    },
                    InputMode::ImportPassword => match k.code {
                        KeyCode::Esc => {
                            app.pass_buf.clear();
                            app.input_mode = InputMode::Normal;
                        }
                        KeyCode::Enter => {
                            let uri = app.uri_buf.trim().to_string();
                            if is_v2_uri(&uri) {
                                match ipc.import_profile_uri(&uri, &app.pass_buf).await {
                                    Ok(sum) => {
                                        app.message = Some(format!(
                                            "Imported {} (WebRTC v2)",
                                            sum.profile_name
                                        ))
                                    }
                                    Err(e) => app.message = Some(e.to_string()),
                                }
                            } else {
                                // v1 profiles are gone: show the reissue hint.
                                app.message = Some(
                                    validate_v2_uri(&uri)
                                        .err()
                                        .map(|e| e.to_string())
                                        .unwrap_or_default(),
                                );
                            }
                            app.uri_buf.clear();
                            app.pass_buf.clear();
                            app.input_mode = InputMode::Normal;
                        }
                        KeyCode::Backspace => {
                            app.pass_buf.pop();
                        }
                        KeyCode::Char(c) => app.pass_buf.push(c),
                        _ => {}
                    },
                    InputMode::Normal => match k.code {
                        KeyCode::Char('q') | KeyCode::Char('Q') => app.should_quit = true,
                        KeyCode::Char('c') | KeyCode::Char('C') => {
                            if let Err(e) = ipc.connect(None).await {
                                app.message = Some(e.to_string());
                            }
                        }
                        KeyCode::Char('d') | KeyCode::Char('D') => {
                            if let Err(e) = ipc.disconnect().await {
                                app.message = Some(e.to_string());
                            }
                        }
                        KeyCode::Char('p') | KeyCode::Char('P') => app.tab = TuiTab::Configurations,
                        KeyCode::Char('s') | KeyCode::Char('S') => app.tab = TuiTab::Settings,
                        KeyCode::Char('l') | KeyCode::Char('L') => app.toggle_language(),
                        KeyCode::Char('m') | KeyCode::Char('M') => {
                            let next = app.next_mode();
                            if let Err(e) = ipc.set_mode(next).await {
                                app.message = Some(e.to_string());
                            }
                        }
                        KeyCode::Char('i') | KeyCode::Char('I') => {
                            app.tab = TuiTab::Configurations;
                            app.input_mode = InputMode::ImportUri;
                        }
                        KeyCode::Tab => {
                            app.tab = match app.tab {
                                TuiTab::Dashboard => TuiTab::Configurations,
                                TuiTab::Configurations => TuiTab::Settings,
                                TuiTab::Settings => TuiTab::Diagnostics,
                                TuiTab::Diagnostics => TuiTab::About,
                                TuiTab::About => TuiTab::Dashboard,
                            };
                            if app.tab == TuiTab::Diagnostics {
                                if let Ok(d) = ipc.run_diagnostics().await {
                                    app.diagnostics = d;
                                }
                            }
                        }
                        _ => {}
                    },
                }
            }
        }

        if app.should_quit {
            break;
        }
    }
    Ok(())
}
