#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod theme;
mod tray;
mod ui;

use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use iced::advanced::Widget as _;
use iced::widget::{column, container};
use iced::{Element, Length, Task, Theme};
use iced_wgpu::glass::{GlassSpec, Spring};
use upn_shared::configuration::{is_v2_uri, validate_v2_uri};
use upn_shared::ipc::IpcClient;
use upn_shared::{
    ConnectionMode, ConnectionState, DesyncSettings, DesyncTestResult, Language, Localizer,
    MetricsSnapshot, ProfileSummary, StatsSnapshot, StatusSnapshot,
};

use crate::ui::home::{HomeCallbacks, HomeView, PingDisplay, PingOutcome};
use crate::ui::settings::{AppPreferences, DesyncFeedback, DesyncTestOutcome};
use crate::ui::Page;

/// Target of the Desync "Test" button: a real TLS handshake through the Desync
/// dialer to a well-known host. The core applies the same defaults for empty
/// values and clamps the timeout to 1000..15000 ms.
const DESYNC_TEST_HOST: &str = "www.google.com";
const DESYNC_TEST_PORT: u16 = 443;
const DESYNC_TEST_TIMEOUT_MS: u32 = 5000;

fn preferences_path() -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA")
            .or_else(|| std::env::var_os("LOCALAPPDATA"))
            .map(|base| {
                std::path::PathBuf::from(base)
                    .join("UPN")
                    .join("settings.json")
            })
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|home| std::path::PathBuf::from(home).join(".config"))
            })
            .map(|base| base.join("upn").join("settings.json"))
    }
}

fn load_preferences() -> AppPreferences {
    preferences_path()
        .and_then(|path| std::fs::read(path).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn save_preferences(prefs: &AppPreferences) -> Result<(), String> {
    let path =
        preferences_path().ok_or_else(|| "could not determine settings directory".to_string())?;
    let parent = path
        .parent()
        .ok_or_else(|| "settings path has no parent directory".to_string())?;
    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let temp = parent.join("settings.json.tmp");
    let bytes = serde_json::to_vec_pretty(prefs).map_err(|e| e.to_string())?;
    std::fs::write(&temp, bytes).map_err(|e| e.to_string())?;
    std::fs::rename(&temp, &path).map_err(|e| e.to_string())
}

fn retry_delay(attempt: u32) -> Duration {
    let base_secs = 1u64.checked_shl(attempt.min(6)).unwrap_or(60).min(60);
    let jitter_limit = (base_secs / 5).max(1);
    let jitter = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos() as u64
        % (jitter_limit + 1);
    Duration::from_secs((base_secs + jitter).min(60))
}

fn parse_split_selected(input: &str) -> Vec<String> {
    input
        .split(',')
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

/// Parses the TTL input of the Desync card: a whole number in 1..=255, the
/// range the core accepts (`desync.ErrInvalidTTL`).
fn parse_desync_ttl(input: &str) -> Option<u8> {
    match input.trim().parse::<u8>() {
        Ok(ttl) if ttl >= 1 => Some(ttl),
        _ => None,
    }
}

fn is_core_unavailable_message(message: &str) -> bool {
    message.starts_with(&upn_shared::UpnError::CoreNotRunning.to_string())
        || message.starts_with("Permission denied")
}

fn core_log_tail() -> Option<String> {
    let local = std::env::var_os("LOCALAPPDATA")?;
    let path = std::path::PathBuf::from(local).join("UPN").join("upnd.log");
    let text = std::fs::read_to_string(path).ok()?;
    let line = text
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())?;
    Some(line.chars().take(160).collect())
}

fn daemon_candidates() -> Vec<std::path::PathBuf> {
    let exe_name = if cfg!(windows) { "upnd.exe" } else { "upnd" };
    let mut candidates = Vec::new();
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
    {
        candidates.push(dir.join(exe_name));
    }
    #[cfg(windows)]
    candidates.push(std::path::PathBuf::from(format!(
        r"C:\Program Files\UPN\{exe_name}"
    )));
    candidates
}

fn ensure_daemon_running() -> Result<(), String> {
    let exe_name = if cfg!(windows) { "upnd.exe" } else { "upnd" };
    let candidate = daemon_candidates()
        .into_iter()
        .find(|p| p.exists())
        .unwrap_or_else(|| std::path::PathBuf::from(exe_name));

    let mut cmd = std::process::Command::new(candidate);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("could not launch upnd: {e}"))
}

#[cfg(windows)]
fn ensure_single_instance() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, SetLastError};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };

    let name: Vec<u16> = "Local\\UPN-Desktop-SingleInstance\0"
        .encode_utf16()
        .collect();
    unsafe {
        SetLastError(0);
        let mutex = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
        let already_running = std::io::Error::last_os_error().raw_os_error() == Some(183);
        if already_running {
            if !mutex.is_null() {
                CloseHandle(mutex);
            }
            // Bring the existing window (including one hidden in the tray) to
            // the foreground instead of starting a second instance.
            let title: Vec<u16> = "UPN\0".encode_utf16().collect();
            let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
            if !hwnd.is_null() {
                ShowWindow(hwnd, SW_RESTORE);
                ShowWindow(hwnd, SW_SHOW);
                SetForegroundWindow(hwnd);
            }
            return false;
        }
        // The mutex handle is intentionally left open until the process exits
        // so later launches can detect this instance.
    }
    true
}

/// Name of the desktop log file next to `upnd.log` (`%LOCALAPPDATA%\UPN\desktop.log`
/// on Windows, `$XDG_STATE_HOME/upn/desktop.log` elsewhere).
fn desktop_log_path() -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA").map(|base| {
            std::path::PathBuf::from(base)
                .join("UPN")
                .join("desktop.log")
        })
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("XDG_STATE_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(|home| std::path::PathBuf::from(home).join(".local").join("state"))
            })
            .map(|base| base.join("upn").join("desktop.log"))
    }
}

fn append_desktop_log(line: &str) {
    let Some(path) = desktop_log_path() else {
        return;
    };
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    use std::io::Write as _;
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = writeln!(file, "{line}");
    }
}

/// Records panics in `desktop.log`; a release Windows build has no console, so a
/// panic would otherwise close the app silently.
fn install_panic_logger() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let location = info
            .location()
            .map(|location| format!("{}:{}", location.file(), location.line()))
            .unwrap_or_else(|| "unknown location".to_owned());
        append_desktop_log(&format!("desktop: panic at {location}: {info}"));
        default_hook(info);
    }));
}

pub fn main() -> iced::Result {
    install_panic_logger();

    #[cfg(windows)]
    if !ensure_single_instance() {
        return Ok(());
    }
    let _ = ensure_daemon_running();

    let initial_uri = std::env::args()
        .nth(1)
        .filter(|a| upn_shared::configuration::is_upn_uri(a));

    // The graphics backend is chosen inside the compositor (vendor/iced_wgpu): the
    // default backend first (DX12 on Windows, with its WARP software adapter, so a
    // machine without a GPU still opens), and OpenGL once if that fails completely.
    // That retry happens in the same event loop, so there is nothing to do here.
    iced::application(
        move || UpnDesktopApp::new(initial_uri.clone()),
        UpnDesktopApp::update,
        UpnDesktopApp::view,
    )
    .title("UPN")
    .theme(Theme::Dark)
    .window(iced::window::Settings {
        size: iced::Size::new(1120.0, 800.0),
        min_size: Some(iced::Size::new(920.0, 660.0)),
        ..iced::window::Settings::default()
    })
    .exit_on_close_request(false)
    .subscription(UpnDesktopApp::subscription)
    .run()
}

struct UpnDesktopApp {
    page: Page,
    lang: Language,
    ipc: IpcClient,
    status: StatusSnapshot,
    metrics: MetricsSnapshot,
    stats: StatsSnapshot,
    profiles: Vec<ProfileSummary>,
    search_query: String,
    uri_input: String,
    password_input: String,
    pending_delete_id: Option<String>,
    feedback: Option<String>,
    prefs: AppPreferences,
    tray_rx: Receiver<tray::TrayCommand>,
    last_core_launch: Instant,
    split_selected_input: String,
    split_input_touched: bool,
    clienthello: String,
    /// Desync (DPI bypass) form state, loaded from `get_desync` and edited in
    /// the Desync card. `desync_dirty` is set by any edit so the one-second
    /// poll does not overwrite what the user is typing.
    desync: DesyncSettings,
    desync_ttl_input: String,
    desync_dirty: bool,
    desync_saving: bool,
    desync_testing: bool,
    desync_test: Option<DesyncTestOutcome>,
    desync_feedback: Option<DesyncFeedback>,
    retry_requested: bool,
    retry_pending: bool,
    retry_attempts: u32,
    connected_since: Option<Instant>,
    stable_connected: bool,
    ping: PingDisplay,
    /// Redraw ticks left at 60 fps, so the liquid-glass springs keep animating after an
    /// interaction (in addition to `iced_wgpu::glass::is_animating()`).
    anim_frames: u32,
    /// Whether the Connect button's glass droplet is currently expanded.
    droplet: bool,
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
enum Message {
    Tick,
    TrayPoll,
    /// 60 fps redraw tick while glass springs are settling.
    AnimTick,
    /// Window resized: the glass frames spring to the new layout.
    Resized,
    /// Left mouse button pressed anywhere in the window (fed to liquid-rust).
    PointerPressed,
    /// Left mouse button released.
    PointerReleased,
    WindowCloseRequested(iced::window::Id),
    ProfilesUpdated(Result<Vec<ProfileSummary>, String>),
    Navigate(Page),
    Connect,
    Disconnect,
    CancelConnect,
    SelectMode(ConnectionMode),
    SelectSplitMode(String),
    SplitSelectedChanged(String),
    SaveSplit,
    SelectClientHello(String),
    ClientHelloResult(Result<upn_shared::ClientHelloState, String>),
    DesyncModeChanged(String),
    DesyncSplitModeChanged(String),
    DesyncFakeSniChanged(String),
    DesyncTtlChanged(String),
    DesyncDnsChanged(String),
    SaveDesync,
    DesyncSaved(Result<DesyncSettings, String>),
    TestDesync,
    DesyncTested(Result<DesyncTestResult, String>),
    Ping,
    PingFinished(Result<upn_shared::PingResult, String>),
    SearchChanged(String),
    UriChanged(String),
    PasswordChanged(String),
    ImportProfile,
    SelectProfile(String),
    RequestDelete(String),
    ConfirmDelete(String),
    CancelDelete,
    ToggleTray(bool),
    ToggleReconnect(bool),
    RetryConnect,
    RetryConnectResult(Result<(), String>),
    Polled(
        Result<StatusSnapshot, String>,
        Result<MetricsSnapshot, String>,
        Result<Vec<ProfileSummary>, String>,
        Result<StatsSnapshot, String>,
        Option<upn_shared::ClientHelloState>,
        Option<DesyncSettings>,
    ),
    ModeResult(ConnectionMode, Result<StatusSnapshot, String>),
    ActionResult(Result<(), String>),
}

impl UpnDesktopApp {
    fn new(initial_uri: Option<String>) -> (Self, Task<Message>) {
        let page = if initial_uri.is_some() {
            Page::Configs
        } else {
            Page::Home
        };
        let app = Self {
            page,
            lang: Language::EnUs,
            ipc: IpcClient::default_paths(),
            status: StatusSnapshot::default(),
            metrics: MetricsSnapshot::default(),
            stats: StatsSnapshot::default(),
            profiles: Vec::new(),
            search_query: String::new(),
            uri_input: initial_uri.unwrap_or_default(),
            password_input: String::new(),
            pending_delete_id: None,
            feedback: None,
            prefs: load_preferences(),
            tray_rx: tray::spawn_tray(),
            last_core_launch: Instant::now(),
            split_selected_input: String::new(),
            split_input_touched: false,
            clienthello: "auto".to_string(),
            desync: DesyncSettings::default(),
            desync_ttl_input: DesyncSettings::default().ttl.to_string(),
            desync_dirty: false,
            desync_saving: false,
            desync_testing: false,
            desync_test: None,
            desync_feedback: None,
            retry_requested: false,
            retry_pending: false,
            retry_attempts: 0,
            connected_since: None,
            stable_connected: false,
            ping: PingDisplay::default(),
            anim_frames: 45,
            droplet: false,
        };
        (app, Task::done(Message::Tick))
    }

    fn subscription(&self) -> iced::Subscription<Message> {
        let mut subscriptions = vec![
            iced::time::every(Duration::from_secs(1)).map(|_| Message::Tick),
            iced::time::every(Duration::from_millis(250)).map(|_| Message::TrayPoll),
            iced::window::close_requests().map(Message::WindowCloseRequested),
            iced::window::resize_events().map(|_| Message::Resized),
            iced::event::listen_with(pointer_event),
        ];

        // Animate the liquid glass at 60 fps while any spring is still settling.
        if self.anim_frames > 0 || iced_wgpu::glass::is_animating() {
            subscriptions
                .push(iced::time::every(Duration::from_millis(16)).map(|_| Message::AnimTick));
        }

        iced::Subscription::batch(subscriptions)
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::TrayPoll => {
                if let Ok(cmd) = self.tray_rx.try_recv() {
                    match cmd {
                        tray::TrayCommand::Show => {
                            return iced::window::latest().and_then(|id| {
                                Task::batch([
                                    iced::window::set_mode(id, iced::window::Mode::Windowed),
                                    iced::window::gain_focus(id),
                                ])
                            });
                        }
                        tray::TrayCommand::Exit => {
                            return iced::exit();
                        }
                    }
                }
            }
            Message::WindowCloseRequested(id) => {
                if self.prefs.minimize_to_tray {
                    return iced::window::set_mode(id, iced::window::Mode::Hidden);
                }
                return iced::window::close(id);
            }
            Message::AnimTick => {
                if self.anim_frames > 0 {
                    self.anim_frames -= 1;
                }
            }
            Message::Resized => {
                self.anim_frames = self.anim_frames.max(45);
            }
            Message::PointerPressed => {
                self.anim_frames = self.anim_frames.max(45);
                self.start_droplet();
            }
            Message::PointerReleased => {
                self.anim_frames = self.anim_frames.max(45);
                if self.droplet {
                    self.droplet = false;
                    iced_wgpu::glass::shrink_into(
                        ui::glass::id::CONNECT_DROPLET,
                        ui::glass::id::CONNECT,
                        Spring::RECEDE,
                    );
                }
            }
            Message::ProfilesUpdated(res) => match res {
                Ok(list) => {
                    self.profiles = list;
                    self.feedback = None;
                }
                Err(e) => {
                    self.feedback = Some(e);
                }
            },
            Message::Tick => {
                let ipc = self.ipc.clone();
                return Task::perform(
                    async move {
                        let st = ipc.get_status().await.map_err(|e| e.to_string());
                        if let Err(msg) = &st {
                            let msg = msg.clone();
                            return (
                                Err(msg.clone()),
                                Err(msg.clone()),
                                Err(msg.clone()),
                                Err(msg),
                                None,
                                None,
                            );
                        }
                        let mt = ipc.get_metrics().await.map_err(|e| e.to_string());
                        let pr = ipc.list_profiles().await.map_err(|e| e.to_string());
                        let stt = ipc.get_stats().await.map_err(|e| e.to_string());
                        let ch = ipc.get_clienthello().await.ok();
                        let ds = ipc.get_desync().await.ok();
                        (st, mt, pr, stt, ch, ds)
                    },
                    |(st, mt, pr, stt, ch, ds)| Message::Polled(st, mt, pr, stt, ch, ds),
                );
            }
            Message::Polled(st, mt, pr, stt, ch, ds) => {
                let core_ok = st.is_ok();
                let status_err = st.as_ref().err().cloned();
                let was_connected = self.status.state.is_operational();
                let mut next_retry = false;
                if let Ok(s) = st {
                    let prior_state = self.status.state;
                    if !self.split_input_touched {
                        self.split_selected_input = s.split_selected.join(", ");
                    }
                    self.status = s;
                    if prior_state.is_operational() != self.status.state.is_operational() {
                        // The last ping belonged to the previous session.
                        self.ping.outcome = None;
                    }
                    if self.status.state.is_operational() {
                        if !prior_state.is_operational() {
                            self.connected_since = Some(Instant::now());
                            self.stable_connected = false;
                        }
                        if !self.stable_connected
                            && self
                                .connected_since
                                .is_some_and(|since| since.elapsed() >= Duration::from_secs(30))
                        {
                            self.retry_attempts = 0;
                            self.stable_connected = true;
                        }
                    } else {
                        self.connected_since = None;
                        self.stable_connected = false;
                    }
                    let dropped =
                        prior_state.is_operational() && !self.status.state.is_operational();
                    next_retry = self.retry_requested
                        && self.prefs.auto_reconnect
                        && (self.status.state == upn_shared::ConnectionState::Error || dropped);
                } else if was_connected && self.retry_requested && self.prefs.auto_reconnect {
                    next_retry = true;
                }
                if let Ok(m) = mt {
                    self.metrics = m;
                }
                if let Ok(p) = pr {
                    self.profiles = p;
                }
                if let Ok(s) = stt {
                    self.stats = s;
                }
                if let Some(c) = ch {
                    if !c.clienthello.is_empty() {
                        self.clienthello = c.clienthello;
                    }
                }
                if let Some(d) = ds {
                    // Load the Desync settings on start (and follow changes made
                    // elsewhere) unless the user is editing the card.
                    if !self.desync_dirty {
                        self.desync_ttl_input = d.ttl.to_string();
                        self.desync = d;
                    }
                }
                if core_ok {
                    if self
                        .feedback
                        .as_deref()
                        .is_some_and(is_core_unavailable_message)
                    {
                        self.feedback = None;
                    }
                } else {
                    let mut launch_err = None;
                    if self.last_core_launch.elapsed() >= Duration::from_secs(3) {
                        self.last_core_launch = Instant::now();
                        if let Err(err) = ensure_daemon_running() {
                            launch_err = Some(err);
                        }
                    }
                    let can_replace = self.feedback.is_none()
                        || self
                            .feedback
                            .as_deref()
                            .is_some_and(is_core_unavailable_message);
                    if can_replace {
                        let base = status_err
                            .unwrap_or_else(|| upn_shared::UpnError::CoreNotRunning.to_string());
                        let detail = launch_err
                            .or_else(|| core_log_tail().map(|line| format!("upnd log: {line}")));
                        self.feedback = Some(match detail {
                            Some(detail) => format!("{base} ({detail})"),
                            None => base,
                        });
                    }
                }
                if next_retry && !self.retry_pending {
                    // Exponential backoff with small time-based jitter; successful stable sessions reset it.
                    let delay = retry_delay(self.retry_attempts);
                    self.retry_attempts = self.retry_attempts.saturating_add(1);
                    self.retry_pending = true;
                    return Task::perform(
                        async move {
                            tokio::time::sleep(delay).await;
                        },
                        |_| Message::RetryConnect,
                    );
                }
            }
            Message::Navigate(p) => {
                self.page = p;
                self.anim_frames = self.anim_frames.max(45);
            }
            Message::Connect => {
                self.retry_requested = true;
                self.retry_pending = false;
                let ipc = self.ipc.clone();
                return Task::perform(
                    async move {
                        ipc.connect(None)
                            .await
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    },
                    Message::ActionResult,
                );
            }
            Message::Disconnect => {
                self.retry_requested = false;
                self.retry_pending = false;
                let ipc = self.ipc.clone();
                return Task::perform(
                    async move {
                        ipc.disconnect()
                            .await
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    },
                    Message::ActionResult,
                );
            }
            Message::CancelConnect => {
                let ipc = self.ipc.clone();
                return Task::perform(
                    async move {
                        ipc.cancel_connect()
                            .await
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    },
                    Message::ActionResult,
                );
            }
            Message::SelectMode(mode) => {
                self.status.mode = mode;
                self.feedback = None;
                let ipc = self.ipc.clone();
                return Task::perform(
                    async move {
                        let res = ipc.set_mode(mode).await.map_err(|e| e.to_string());
                        (mode, res)
                    },
                    |(m, res)| Message::ModeResult(m, res),
                );
            }
            Message::ModeResult(_requested, res) => {
                match res {
                    Ok(snapshot) => {
                        self.status = snapshot;
                        self.feedback = None;
                    }
                    Err(err) => {
                        self.feedback = Some(err);
                    }
                }
                return Task::done(Message::Tick);
            }
            Message::Ping => {
                if self.ping.pending {
                    return Task::none();
                }
                self.ping.pending = true;
                self.ping.outcome = None;
                let ipc = self.ipc.clone();
                return Task::perform(
                    async move { ipc.ping().await.map_err(|e| e.to_string()) },
                    Message::PingFinished,
                );
            }
            Message::PingFinished(result) => {
                self.ping.pending = false;
                match result {
                    Ok(r) if r.ok => {
                        // Keep the Ping / RTT row in sync immediately; the
                        // daemon also stores this RTT so the next metrics poll
                        // reports the same value.
                        self.metrics.rtt_ms = Some(r.rtt_ms);
                        self.ping.outcome = Some(PingOutcome::Success {
                            rtt_ms: r.rtt_ms,
                            target: r.target,
                            via: r.via,
                        });
                    }
                    Ok(r) => {
                        let detail = if r.detail.is_empty() {
                            "not connected".to_string()
                        } else {
                            r.detail
                        };
                        self.ping.outcome = Some(PingOutcome::Failure { detail });
                    }
                    Err(err) => {
                        let detail = if err.to_lowercase().contains("timed out") {
                            "ping timed out".to_string()
                        } else {
                            err
                        };
                        self.ping.outcome = Some(PingOutcome::Failure { detail });
                    }
                }
            }
            Message::SelectSplitMode(mode) => {
                let selected = parse_split_selected(&self.split_selected_input);
                self.split_input_touched = false;
                let ipc = self.ipc.clone();
                return Task::perform(
                    async move {
                        ipc.set_split(&mode, &selected)
                            .await
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    },
                    Message::ActionResult,
                );
            }
            Message::SplitSelectedChanged(value) => {
                self.split_selected_input = value;
                self.split_input_touched = true;
            }
            Message::SelectClientHello(profile) => {
                self.clienthello = profile.clone();
                self.feedback = None;
                let ipc = self.ipc.clone();
                return Task::perform(
                    async move {
                        ipc.set_clienthello(&profile)
                            .await
                            .map_err(|e| e.to_string())
                    },
                    Message::ClientHelloResult,
                );
            }
            Message::ClientHelloResult(res) => match res {
                Ok(state) => {
                    if !state.clienthello.is_empty() {
                        self.clienthello = state.clienthello;
                    }
                    self.feedback = None;
                }
                Err(err) => {
                    self.feedback = Some(err);
                    return Task::done(Message::Tick);
                }
            },
            Message::SaveSplit => {
                let mode = self.status.split_mode.clone();
                let selected = parse_split_selected(&self.split_selected_input);
                self.status.split_selected = selected.clone();
                self.split_input_touched = false;
                let ipc = self.ipc.clone();
                return Task::perform(
                    async move {
                        ipc.set_split(&mode, &selected)
                            .await
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    },
                    Message::ActionResult,
                );
            }
            Message::DesyncModeChanged(mode) => {
                self.desync.mode = mode;
                self.desync_edited();
            }
            Message::DesyncSplitModeChanged(mode) => {
                self.desync.split_mode = mode;
                self.desync_edited();
            }
            Message::DesyncFakeSniChanged(value) => {
                self.desync.fake_sni = value;
                self.desync_edited();
            }
            Message::DesyncTtlChanged(value) => {
                self.desync_ttl_input = value;
                self.desync_edited();
            }
            Message::DesyncDnsChanged(value) => {
                self.desync.dns = value;
                self.desync_edited();
            }
            Message::SaveDesync => {
                if self.desync_saving || self.desync_testing {
                    return Task::none();
                }
                // The TTL input is free text while editing; validate it here so
                // the core never sees a value it would only reject.
                let ttl = match parse_desync_ttl(&self.desync_ttl_input) {
                    Some(ttl) => ttl,
                    None => {
                        self.desync_feedback = Some(DesyncFeedback::Error(
                            Localizer::new(self.lang)
                                .t("settings.desync_ttl_invalid")
                                .to_string(),
                        ));
                        return Task::none();
                    }
                };
                self.desync.ttl = ttl;
                self.desync_saving = true;
                self.desync_feedback = None;
                let settings = self.desync.clone();
                let ipc = self.ipc.clone();
                return Task::perform(
                    async move { ipc.set_desync(&settings).await.map_err(|e| e.to_string()) },
                    Message::DesyncSaved,
                );
            }
            Message::DesyncSaved(result) => {
                self.desync_saving = false;
                match result {
                    Ok(saved) => {
                        // The core answers with the stored (normalized) config.
                        self.desync_ttl_input = saved.ttl.to_string();
                        self.desync = saved;
                        self.desync_dirty = false;
                        self.desync_feedback = Some(DesyncFeedback::Saved);
                    }
                    Err(err) => self.desync_feedback = Some(DesyncFeedback::Error(err)),
                }
            }
            Message::TestDesync => {
                if self.desync_saving || self.desync_testing || self.desync_test_blocked() {
                    return Task::none();
                }
                self.desync_testing = true;
                self.desync_test = None;
                let ipc = self.ipc.clone();
                return Task::perform(
                    async move {
                        ipc.test_desync(DESYNC_TEST_HOST, DESYNC_TEST_PORT, DESYNC_TEST_TIMEOUT_MS)
                            .await
                            .map_err(|e| e.to_string())
                    },
                    Message::DesyncTested,
                );
            }
            Message::DesyncTested(result) => {
                self.desync_testing = false;
                self.desync_test = Some(match result {
                    Ok(r) if r.ok => DesyncTestOutcome::Success {
                        rtt_ms: r.rtt_ms,
                        detail: r.detail,
                    },
                    Ok(r) => DesyncTestOutcome::Failure {
                        detail: if r.detail.is_empty() {
                            "test failed".to_string()
                        } else {
                            r.detail
                        },
                    },
                    Err(err) => DesyncTestOutcome::Failure { detail: err },
                });
            }
            Message::SearchChanged(q) => self.search_query = q,
            Message::UriChanged(u) => self.uri_input = u,
            Message::PasswordChanged(p) => self.password_input = p,
            Message::ImportProfile => {
                if is_v2_uri(&self.uri_input) {
                    // upn://v2 profiles are signed; the Go core verifies the
                    // Ed25519 signature and decodes the DTLS fingerprint.
                    let ipc = self.ipc.clone();
                    let uri = self.uri_input.trim().to_string();
                    let password = self.password_input.clone();
                    self.uri_input.clear();
                    self.password_input.clear();
                    self.feedback = None;
                    return Task::perform(
                        async move {
                            ipc.import_profile_uri(&uri, &password)
                                .await
                                .map_err(|e| e.to_string())?;
                            ipc.list_profiles().await.map_err(|e| e.to_string())
                        },
                        Message::ProfilesUpdated,
                    );
                }
                // Only upn://v2 profiles are supported. A upn://v1 link gets a
                // clear "reissue from server" message instead of being imported.
                match validate_v2_uri(&self.uri_input) {
                    Ok(()) => {}
                    Err(e) => {
                        let loc = Localizer::new(self.lang);
                        self.feedback = Some(format!("{}: {}", loc.t(e.message_key()), e));
                    }
                }
            }
            Message::SelectProfile(id) => {
                let ipc = self.ipc.clone();
                return Task::perform(
                    async move {
                        ipc.select_profile(&id)
                            .await
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    },
                    Message::ActionResult,
                );
            }
            Message::RequestDelete(id) => self.pending_delete_id = Some(id),
            Message::CancelDelete => self.pending_delete_id = None,
            Message::ConfirmDelete(id) => {
                self.pending_delete_id = None;
                let ipc = self.ipc.clone();
                return Task::perform(
                    async move { ipc.remove_profile(&id).await.map_err(|e| e.to_string()) },
                    Message::ActionResult,
                );
            }
            Message::ToggleTray(v) => {
                self.prefs.minimize_to_tray = v;
                if let Err(err) = save_preferences(&self.prefs) {
                    self.feedback = Some(format!("Could not save settings: {err}"));
                }
            }
            Message::ToggleReconnect(v) => {
                self.prefs.auto_reconnect = v;
                if !v {
                    self.retry_pending = false;
                }
                if let Err(err) = save_preferences(&self.prefs) {
                    self.feedback = Some(format!("Could not save settings: {err}"));
                }
            }
            Message::RetryConnect => {
                if self.retry_requested
                    && self.prefs.auto_reconnect
                    && !self.status.state.is_operational()
                {
                    let ipc = self.ipc.clone();
                    return Task::perform(
                        async move {
                            ipc.connect(None)
                                .await
                                .map(|_| ())
                                .map_err(|e| e.to_string())
                        },
                        Message::RetryConnectResult,
                    );
                }
                self.retry_pending = false;
            }
            Message::RetryConnectResult(result) => {
                self.retry_pending = false;
                if let Err(err) = result {
                    self.feedback = Some(err);
                }
                return Task::done(Message::Tick);
            }
            Message::ActionResult(res) => {
                if let Err(err) = res {
                    self.feedback = Some(err);
                } else {
                    self.feedback = None;
                }
                return Task::done(Message::Tick);
            }
        }
        Task::none()
    }

    fn view(&self) -> Element<'_, Message> {
        let loc = Localizer::new(self.lang);
        let nav = ui::nav::view(self.page, loc, Message::Navigate);

        let active_profile = self.profiles.iter().find(|p| p.active);

        let body: Element<'_, Message> = match self.page {
            Page::Home => ui::home::view(
                HomeView {
                    loc,
                    status: &self.status,
                    metrics: &self.metrics,
                    active_profile,
                    ping: &self.ping,
                },
                HomeCallbacks {
                    on_connect: Message::Connect,
                    on_disconnect: Message::Disconnect,
                    on_cancel: Message::CancelConnect,
                    on_open_configs: Message::Navigate(Page::Configs),
                    on_ping: Message::Ping,
                },
            ),
            Page::Configs => ui::configs::view(
                loc,
                &self.profiles,
                &self.search_query,
                &self.uri_input,
                &self.password_input,
                self.pending_delete_id.as_deref(),
                self.feedback.as_deref(),
                Message::SearchChanged,
                Message::UriChanged,
                Message::PasswordChanged,
                Message::ImportProfile,
                Message::SelectProfile,
                Message::RequestDelete,
                Message::ConfirmDelete,
                Message::CancelDelete,
            ),
            Page::Settings => ui::settings::view(
                ui::settings::SettingsView {
                    loc,
                    current_mode: self.status.mode,
                    status: &self.status,
                    stats: &self.stats,
                    dtls_fingerprint: active_profile
                        .map(|p| p.dtls_fingerprint.as_str())
                        .unwrap_or(""),
                    split_mode: &self.status.split_mode,
                    split_selected_input: &self.split_selected_input,
                    clienthello: &self.clienthello,
                    desync: &self.desync,
                    desync_ttl_input: &self.desync_ttl_input,
                    desync_saving: self.desync_saving,
                    desync_testing: self.desync_testing,
                    desync_test_blocked: self.desync_test_blocked(),
                    desync_test: self.desync_test.as_ref(),
                    desync_feedback: self.desync_feedback.as_ref(),
                    prefs: &self.prefs,
                    feedback: self.feedback.as_deref(),
                },
                ui::settings::SettingsCallbacks {
                    on_select_mode: Box::new(Message::SelectMode),
                    on_select_split_mode: Box::new(Message::SelectSplitMode),
                    on_split_input: Box::new(Message::SplitSelectedChanged),
                    on_save_split: Message::SaveSplit,
                    on_toggle_tray: Box::new(Message::ToggleTray),
                    on_toggle_reconnect: Box::new(Message::ToggleReconnect),
                    on_select_clienthello: Box::new(Message::SelectClientHello),
                    on_desync_mode: Box::new(Message::DesyncModeChanged),
                    on_desync_split_mode: Box::new(Message::DesyncSplitModeChanged),
                    on_desync_fake_sni: Box::new(Message::DesyncFakeSniChanged),
                    on_desync_ttl: Box::new(Message::DesyncTtlChanged),
                    on_desync_dns: Box::new(Message::DesyncDnsChanged),
                    on_desync_test: Message::TestDesync,
                    on_desync_save: Message::SaveDesync,
                },
            ),
        };

        // The Connect droplet lives in the compositor, not in the widget tree: while it is
        // expanded, record it each frame over the Connect button's bounds.
        if self.droplet {
            if let Some(bounds) = ui::glass::bounds(ui::glass::id::CONNECT) {
                // `hold` keeps the compositor from re-targeting the droplet's own morph
                // spring with the layout frame.
                iced_wgpu::glass::record(droplet_spec(bounds, self.connect_material()).hold());
            }
        }

        // The root is transparent: the compositor draws the wallpaper and the glass
        // surfaces behind the iced widgets.
        container(column![
            nav,
            container(body)
                .padding(20)
                .height(Length::Fill)
                .style(theme::transparent),
        ])
        .width(Length::Fill)
        .height(Length::Fill)
        .style(theme::transparent)
        ._boxed()
    }

    fn connect_material(&self) -> ui::glass::GlassMaterial {
        let has_profile = self.profiles.iter().any(|p| p.active);
        // Desync needs no profile, so its Connect toggle is actionable without one.
        let can_connect = has_profile || self.status.mode == ConnectionMode::Desync;
        ui::home::connect_material(self.status.state, can_connect)
    }

    /// Test is refused while a session is active or starting: `test_desync`
    /// dials through an unprotected socket outside the tunnel.
    fn desync_test_blocked(&self) -> bool {
        self.status.state.is_operational()
            || self.status.state.is_in_progress()
            || self.status.state == ConnectionState::Disconnecting
    }

    /// Any edit of the Desync card: keep the poll from overwriting the form and
    /// drop the now stale Test / Saved feedback.
    fn desync_edited(&mut self) {
        self.desync_dirty = true;
        self.desync_feedback = None;
        self.desync_test = None;
    }

    /// Expands the glass droplet out of the Connect toggle when it is pressed.
    fn start_droplet(&mut self) {
        if self.page != Page::Home || self.droplet {
            return;
        }

        let Some(bounds) = ui::glass::bounds(ui::glass::id::CONNECT) else {
            return;
        };

        let (x, y) = ui::glass::pointer();
        if x < bounds.x
            || x > bounds.x + bounds.width
            || y < bounds.y
            || y > bounds.y + bounds.height
        {
            return;
        }

        if !self.connect_actionable() {
            return;
        }

        self.droplet = true;
        iced_wgpu::glass::morph_from(
            ui::glass::id::CONNECT,
            droplet_spec(bounds, self.connect_material()),
            Spring::EMERGE,
        );
    }

    fn connect_actionable(&self) -> bool {
        match self.status.state {
            ConnectionState::Connected | ConnectionState::DataPlaneOperational => true,
            ConnectionState::Connecting
            | ConnectionState::EndpointReachable
            | ConnectionState::SessionEstablishing
            | ConnectionState::Authenticated
            | ConnectionState::Reconnecting => true,
            ConnectionState::Disconnected | ConnectionState::Error => {
                self.profiles.iter().any(|p| p.active) || self.status.mode == ConnectionMode::Desync
            }
            ConnectionState::Disconnecting => false,
        }
    }
}

/// The droplet glass of the pressed Connect toggle: the button's capsule, swollen by a
/// ring of glass on both axes and stacked above the button.
fn droplet_spec(bounds: iced::Rectangle, material: ui::glass::GlassMaterial) -> GlassSpec {
    GlassSpec::new(
        ui::glass::id::CONNECT_DROPLET,
        bounds.x - 10.0,
        bounds.y - 10.0,
        bounds.width + 20.0,
        bounds.height + 20.0,
    )
    .capsule()
    .material(material)
    .z(4)
}

/// Feeds pointer events to the liquid-glass scene and turns button presses into messages
/// so the app can grow / shrink the Connect droplet.
fn pointer_event(
    event: iced::Event,
    _status: iced::event::Status,
    _window: iced::window::Id,
) -> Option<Message> {
    match event {
        iced::Event::Mouse(iced::mouse::Event::CursorMoved { position }) => {
            iced_wgpu::glass::pointer_move(position.x, position.y);
            ui::glass::set_pointer(position.x, position.y);
            None
        }
        iced::Event::Mouse(iced::mouse::Event::ButtonPressed(iced::mouse::Button::Left)) => {
            let (x, y) = ui::glass::pointer();
            iced_wgpu::glass::pointer_down(x, y);
            Some(Message::PointerPressed)
        }
        iced::Event::Mouse(iced::mouse::Event::ButtonReleased(iced::mouse::Button::Left)) => {
            iced_wgpu::glass::pointer_up();
            Some(Message::PointerReleased)
        }
        _ => None,
    }
}

#[cfg(test)]
mod startup_tests {
    use super::*;

    #[test]
    fn desktop_log_is_appended_under_the_state_or_local_directory() {
        let base =
            std::env::temp_dir().join(format!("upn-desktop-log-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        #[cfg(windows)]
        std::env::set_var("LOCALAPPDATA", &base);
        #[cfg(not(windows))]
        std::env::set_var("XDG_STATE_HOME", &base);

        append_desktop_log("first line");
        append_desktop_log("second line");

        let path = desktop_log_path().expect("log path");
        let text = std::fs::read_to_string(path).expect("log file");
        assert!(text.contains("first line"));
        assert!(text.contains("second line"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn opengl_fallback_only_when_gl_is_among_several_backends_and_not_pinned() {
        use iced_wgpu::wgpu::Backends;
        use iced_wgpu::window::compositor::should_try_opengl_fallback as should;

        assert!(should(false, Backends::all()));
        assert!(should(false, Backends::DX12 | Backends::GL));
        assert!(!should(true, Backends::all()));
        assert!(!should(false, Backends::GL));
        assert!(!should(false, Backends::DX12));
    }

    #[test]
    fn desync_ttl_accepts_only_the_range_the_core_allows() {
        assert_eq!(parse_desync_ttl("3"), Some(3));
        assert_eq!(parse_desync_ttl(" 255 "), Some(255));
        assert_eq!(parse_desync_ttl("1"), Some(1));
        // 0 and 256 are outside 1..=255 (ErrInvalidTTL in the core).
        assert_eq!(parse_desync_ttl("0"), None);
        assert_eq!(parse_desync_ttl("256"), None);
        assert_eq!(parse_desync_ttl("-3"), None);
        assert_eq!(parse_desync_ttl(""), None);
        assert_eq!(parse_desync_ttl("abc"), None);
        assert_eq!(parse_desync_ttl("3.5"), None);
    }
}
