#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod theme;
mod tray;
mod ui;

use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use iced::widget::{column, container};
use iced::{Element, Length, Task, Theme};
use upn_shared::configuration::import_from_uri;
use upn_shared::ipc::IpcClient;
use upn_shared::{
    ConnectionMode, DnsConfig, DnsState, Language, Localizer, MetricsSnapshot, ProfileSummary,
    StatusSnapshot, TransportMode,
};

use crate::ui::settings::AppPreferences;
use crate::ui::Page;

fn parse_split_selected(input: &str) -> Vec<String> {
    input
        .split(',')
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
        .collect()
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

pub fn main() -> iced::Result {
    #[cfg(windows)]
    if !ensure_single_instance() {
        return Ok(());
    }
    let _ = ensure_daemon_running();

    let initial_uri = std::env::args()
        .nth(1)
        .filter(|a| upn_shared::configuration::is_upn_uri(a));

    iced::application("UPN", UpnDesktopApp::update, UpnDesktopApp::view)
        .theme(|_| Theme::Dark)
        .exit_on_close_request(false)
        .subscription(UpnDesktopApp::subscription)
        .run_with(move || UpnDesktopApp::new(initial_uri))
}

struct UpnDesktopApp {
    page: Page,
    lang: Language,
    ipc: IpcClient,
    status: StatusSnapshot,
    metrics: MetricsSnapshot,
    profiles: Vec<ProfileSummary>,
    dns_state: DnsState,
    dns_mode_custom: bool,
    dns_pv4: String,
    dns_sv4: String,
    dns_pv6: String,
    dns_sv6: String,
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
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
enum Message {
    Tick,
    TrayPoll,
    WindowCloseRequested(iced::window::Id),
    ProfilesUpdated(Result<Vec<ProfileSummary>, String>),
    Navigate(Page),
    Connect,
    Disconnect,
    CancelConnect,
    SelectMode(ConnectionMode),
    SelectTransport(TransportMode),
    SelectDPIVector(String),
    SelectSplitMode(String),
    SplitSelectedChanged(String),
    SaveSplit,
    RunDiagnostics,
    SearchChanged(String),
    UriChanged(String),
    PasswordChanged(String),
    ImportProfile,
    SelectProfile(String),
    RequestDelete(String),
    ConfirmDelete(String),
    CancelDelete,
    ToggleDnsCustom(bool),
    DnsPv4(String),
    DnsSv4(String),
    DnsPv6(String),
    DnsSv6(String),
    SaveDns,
    ToggleStartup(bool),
    ToggleTray(bool),
    ToggleReconnect(bool),
    ToggleStartMin(bool),
    ToggleKillSwitch(bool),
    Polled(
        Result<StatusSnapshot, String>,
        Result<MetricsSnapshot, String>,
        Result<Vec<ProfileSummary>, String>,
        Result<DnsState, String>,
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
            profiles: Vec::new(),
            dns_state: DnsState::default(),
            dns_mode_custom: false,
            dns_pv4: String::new(),
            dns_sv4: String::new(),
            dns_pv6: String::new(),
            dns_sv6: String::new(),
            search_query: String::new(),
            uri_input: initial_uri.unwrap_or_default(),
            password_input: String::new(),
            pending_delete_id: None,
            feedback: None,
            prefs: AppPreferences::default(),
            tray_rx: tray::spawn_tray(),
            last_core_launch: Instant::now(),
            split_selected_input: String::new(),
            split_input_touched: false,
        };
        (app, Task::done(Message::Tick))
    }

    fn subscription(&self) -> iced::Subscription<Message> {
        iced::Subscription::batch([
            iced::time::every(Duration::from_secs(1)).map(|_| Message::Tick),
            iced::time::every(Duration::from_millis(250)).map(|_| Message::TrayPoll),
            iced::window::close_requests().map(Message::WindowCloseRequested),
        ])
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::TrayPoll => {
                if let Ok(cmd) = self.tray_rx.try_recv() {
                    match cmd {
                        tray::TrayCommand::Show => {
                            return iced::window::get_latest().and_then(|id| {
                                Task::batch([
                                    iced::window::change_mode(id, iced::window::Mode::Windowed),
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
                    return iced::window::change_mode(id, iced::window::Mode::Hidden);
                }
                return iced::window::close(id);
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
                            );
                        }
                        let mt = ipc.get_metrics().await.map_err(|e| e.to_string());
                        let pr = ipc.list_profiles().await.map_err(|e| e.to_string());
                        let dn = ipc.get_dns().await.map_err(|e| e.to_string());
                        (st, mt, pr, dn)
                    },
                    |(st, mt, pr, dn)| Message::Polled(st, mt, pr, dn),
                );
            }
            Message::Polled(st, mt, pr, dn) => {
                let core_ok = st.is_ok();
                let status_err = st.as_ref().err().cloned();
                if let Ok(s) = st {
                    if !self.split_input_touched {
                        self.split_selected_input = s.split_selected.join(", ");
                    }
                    self.status = s;
                }
                if let Ok(m) = mt {
                    self.metrics = m;
                }
                if let Ok(p) = pr {
                    self.profiles = p;
                }
                if let Ok(d) = dn {
                    self.dns_state = d;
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
            }
            Message::Navigate(p) => self.page = p,
            Message::Connect => {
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
            Message::RunDiagnostics => {
                let ipc = self.ipc.clone();
                return Task::perform(
                    async move {
                        ipc.run_diagnostics()
                            .await
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    },
                    Message::ActionResult,
                );
            }
            Message::SelectTransport(transport) => {
                let ipc = self.ipc.clone();
                return Task::perform(
                    async move {
                        ipc.set_transport(transport)
                            .await
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    },
                    Message::ActionResult,
                );
            }
            Message::SelectDPIVector(vector) => {
                let ipc = self.ipc.clone();
                return Task::perform(
                    async move {
                        ipc.set_dpi_vector(&vector)
                            .await
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    },
                    Message::ActionResult,
                );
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
            Message::SearchChanged(q) => self.search_query = q,
            Message::UriChanged(u) => self.uri_input = u,
            Message::PasswordChanged(p) => self.password_input = p,
            Message::ImportProfile => {
                match import_from_uri(&self.uri_input, &self.password_input) {
                    Ok(prof) => {
                        let ipc = self.ipc.clone();
                        self.uri_input.clear();
                        self.password_input.clear();
                        self.feedback = None;
                        return Task::perform(
                            async move {
                                ipc.import_profile(&prof).await.map_err(|e| e.to_string())?;
                                ipc.list_profiles().await.map_err(|e| e.to_string())
                            },
                            Message::ProfilesUpdated,
                        );
                    }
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
            Message::ToggleDnsCustom(v) => self.dns_mode_custom = v,
            Message::DnsPv4(v) => self.dns_pv4 = v,
            Message::DnsSv4(v) => self.dns_sv4 = v,
            Message::DnsPv6(v) => self.dns_pv6 = v,
            Message::DnsSv6(v) => self.dns_sv6 = v,
            Message::SaveDns => {
                let cfg = DnsConfig {
                    mode: if self.dns_mode_custom {
                        "custom"
                    } else {
                        "auto"
                    }
                    .into(),
                    primary_v4: self.dns_pv4.clone(),
                    secondary_v4: self.dns_sv4.clone(),
                    primary_v6: self.dns_pv6.clone(),
                    secondary_v6: self.dns_sv6.clone(),
                };
                let ipc = self.ipc.clone();
                return Task::perform(
                    async move {
                        ipc.set_dns(&cfg)
                            .await
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    },
                    Message::ActionResult,
                );
            }
            Message::ToggleStartup(v) => self.prefs.launch_at_startup = v,
            Message::ToggleTray(v) => self.prefs.minimize_to_tray = v,
            Message::ToggleReconnect(v) => self.prefs.auto_reconnect = v,
            Message::ToggleStartMin(v) => self.prefs.start_minimized = v,
            Message::ToggleKillSwitch(v) => self.prefs.kill_switch = v,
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
                loc,
                &self.status,
                &self.metrics,
                active_profile,
                Message::Connect,
                Message::Disconnect,
                Message::CancelConnect,
                Message::Navigate(Page::Configs),
                Message::RunDiagnostics,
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
                loc,
                self.status.mode,
                self.status.transport,
                &self.status.dpi_vector,
                &self.status.split_mode,
                &self.split_selected_input,
                &self.dns_state,
                self.dns_mode_custom,
                &self.dns_pv4,
                &self.dns_sv4,
                &self.dns_pv6,
                &self.dns_sv6,
                &self.prefs,
                self.feedback.as_deref(),
                Message::SelectMode,
                Message::SelectTransport,
                Message::SelectDPIVector,
                Message::SelectSplitMode,
                Message::SplitSelectedChanged,
                Message::SaveSplit,
                Message::ToggleDnsCustom,
                Message::DnsPv4,
                Message::DnsSv4,
                Message::DnsPv6,
                Message::DnsSv6,
                Message::SaveDns,
                Message::ToggleStartup,
                Message::ToggleTray,
                Message::ToggleReconnect,
                Message::ToggleStartMin,
                Message::ToggleKillSwitch,
            ),
        };

        container(column![
            nav,
            container(body).padding(20).height(Length::Fill)
        ])
        .width(Length::Fill)
        .height(Length::Fill)
        .style(|_| container::Style {
            background: Some(iced::Background::Color(theme::BG_PRIMARY)),
            text_color: Some(theme::TEXT_PRIMARY),
            ..Default::default()
        })
        .into()
    }
}
