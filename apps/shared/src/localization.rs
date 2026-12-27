use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Language {
    #[serde(rename = "fa-IR")]
    FaIr,
    #[serde(rename = "en-US")]
    EnUs,
}

impl Default for Language {
    /// Persian (fa-IR) is the mandatory default language on first installation.
    fn default() -> Self {
        Self::FaIr
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextDirection {
    Rtl,
    Ltr,
}

impl Language {
    pub fn direction(self) -> TextDirection {
        match self {
            Language::FaIr => TextDirection::Rtl,
            Language::EnUs => TextDirection::Ltr,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Language::FaIr => "fa-IR",
            Language::EnUs => "en-US",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Language::FaIr => "فارسی",
            Language::EnUs => "English",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Localizer {
    pub lang: Language,
}

impl Localizer {
    pub fn new(lang: Language) -> Self {
        Self { lang }
    }

    pub fn dir(self) -> TextDirection {
        self.lang.direction()
    }

    pub fn t(self, key: &str) -> &'static str {
        match self.lang {
            Language::FaIr => fa_ir(key),
            Language::EnUs => en_us(key),
        }
    }
}

fn fa_ir(key: &str) -> &'static str {
    match key {
        "app.title" => "UPN — شبکه خصوصی امن",
        "nav.home" => "خانه",
        "nav.configs" => "کانفیگ‌ها",
        "nav.settings" => "تنظیمات",
        "nav.diagnostics" => "عیب‌یابی",
        "nav.about" => "درباره",
        "status.disconnected" => "قطع شده",
        "status.connecting" => "در حال اتصال...",
        "status.connected" => "متصل",
        "status.reconnecting" => "در حال اتصال مجدد...",
        "status.disconnecting" => "در حال قطع اتصال...",
        "status.error" => "خطا در اتصال",
        "action.connect" => "اتصال",
        "action.disconnect" => "قطع اتصال",
        "action.cancel" => "لغو",
        "action.import" => "افزودن کانفیگ",
        "action.paste" => "جای‌گذاری",
        "action.import_file" => "وارد کردن فایل .upn",
        "action.import_clipboard" => "وارد کردن از کلیپ‌بورد",
        "action.export" => "خروجی امن",
        "action.copy" => "کپی",
        "action.delete" => "حذف",
        "action.confirm_delete" => "تایید حذف پروفایل",
        "action.select" => "انتخاب",
        "action.save" => "ذخیره",
        "action.run_diagnostics" => "اجرای عیب‌یابی",
        "action.check_updates" => "بررسی به‌روزرسانی",
        "home.selected_profile" => "پروفایل فعال",
        "home.no_profile" => "پروفایلی انتخاب نشده است",
        "home.endpoint" => "نشانی سرور",
        "home.peer_id" => "شناسه همتا",
        "home.transport" => "انتقال فعال",
        "home.mode" => "حالت اتصال",
        "home.exit_node" => "گره خروجی",
        "home.metrics" => "اطلاعات شبکه",
        "home.ping" => "پینگ / RTT",
        "home.download" => "سرعت دانلود",
        "home.upload" => "سرعت آپلود",
        "home.duration" => "مدت نشست",
        "home.packet_loss" => "اتلاف بسته",
        "home.unavailable" => "در دسترس نیست",
        "configs.title" => "مدیریت کانفیگ‌ها",
        "configs.search" => "جستجوی پروفایل...",
        "configs.uri_placeholder" => "لینک upn://v1/... را اینجا جای‌گذاری کنید",
        "configs.password_prompt" => "رمز عبور پیکربندی",
        "configs.fingerprint" => "اثر انگشت SHA-256",
        "configs.active_badge" => "فعال",
        "configs.cannot_delete_active" => "امکان حذف پروفایل فعال وجود ندارد",
        "settings.title" => "تنظیمات",
        "settings.dns" => "تنظیمات DNS",
        "settings.dns_auto" => "خودکار",
        "settings.dns_custom" => "سفارشی",
        "settings.dns_primary_v4" => "DNS اصلی IPv4",
        "settings.dns_secondary_v4" => "DNS دوم IPv4",
        "settings.dns_primary_v6" => "DNS اصلی IPv6",
        "settings.dns_secondary_v6" => "DNS دوم IPv6",
        "settings.dns_effective" => "DNS فعال کنونی",
        "settings.language" => "زبان برنامه",
        "settings.mode" => "حالت اتصال",
        "settings.mode_proxy" => "پراکسی سیستم",
        "settings.mode_tun" => "حالت TUN",
        "settings.mode_proxy_note" => "حالت پراکسی سیستم فقط برنامه‌هایی را هدایت می‌کند که از پراکسی سیستم پشتیبانی می‌کنند و همه ترافیک UDP را تونل نمی‌کند.",
        "settings.startup" => "اجرا هنگام راه‌اندازی ویندوز",
        "settings.minimize_tray" => "کوچک‌سازی به سینی سیستم",
        "settings.auto_reconnect" => "اتصال مجدد خودکار",
        "settings.start_minimized" => "شروع در حالت کوچک‌شده",
        "settings.kill_switch" => "کلید قطع اضطراری (Kill Switch)",
        "error.core_not_running" => "هسته UPN در حال اجرا نیست",
        "error.core_version_mismatch" => "ناسازگاری نسخه پروتکل هسته UPN",
        "error.permission_denied" => "دسترسی مجاز نیست؛ دسترسی مدیر سیستم لازم است",
        "error.tunnel_driver_missing" => "درایور رسمی Wintun یافت نشد",
        "error.tunnel_init_failed" => "راه‌اندازی آداپتور TUN ناموفق بود",
        "error.invalid_configuration" => "پیکربندی نامعتبر است",
        "error.decryption_failed" => "رمزگشایی ناموفق بود؛ رمز عبور نادرست یا فایل مخدوش است",
        "error.unsupported_version" => "نسخه پیکربندی پشتیبانی نمی‌شود",
        "error.transport_unavailable" => "بستر انتقال در دسترس نیست",
        "error.server_unreachable" => "سرور در دسترس نیست",
        "error.port_in_use" => "پورت انتخاب‌شده در حال استفاده است",
        "error.dns_failed" => "اعمال تنظیمات DNS ناموفق بود",
        "error.route_failed" => "تنظیم مسیرهای شبکه ناموفق بود",
        "error.proxy_failed" => "تنظیم پراکسی سیستم ناموفق بود",
        "error.ipc_failed" => "ارتباط با هسته UPN برقرار نشد",
        "error.io" => "خطای سیستم یا ورودی/خروجی",
        _ => "نامشخص",
    }
}

fn en_us(key: &str) -> &'static str {
    match key {
        "app.title" => "UPN — Ultimate Private Network",
        "nav.home" => "Home",
        "nav.configs" => "Configurations",
        "nav.settings" => "Settings",
        "nav.diagnostics" => "Diagnostics",
        "nav.about" => "About",
        "status.disconnected" => "Disconnected",
        "status.connecting" => "Connecting...",
        "status.connected" => "Connected",
        "status.reconnecting" => "Reconnecting...",
        "status.disconnecting" => "Disconnecting...",
        "status.error" => "Connection Error",
        "action.connect" => "Connect",
        "action.disconnect" => "Disconnect",
        "action.cancel" => "Cancel",
        "action.import" => "Import Configuration",
        "action.paste" => "Paste",
        "action.import_file" => "Import .upn File",
        "action.import_clipboard" => "Import from Clipboard",
        "action.export" => "Secure Export",
        "action.copy" => "Copy",
        "action.delete" => "Delete",
        "action.confirm_delete" => "Confirm Profile Deletion",
        "action.select" => "Select",
        "action.save" => "Save",
        "action.run_diagnostics" => "Run Diagnostics",
        "action.check_updates" => "Check for Updates",
        "home.selected_profile" => "Selected Profile",
        "home.no_profile" => "No profile selected",
        "home.endpoint" => "Server Endpoint",
        "home.peer_id" => "Peer ID",
        "home.transport" => "Active Transport",
        "home.mode" => "Connection Mode",
        "home.exit_node" => "Exit Node",
        "home.metrics" => "Network Information",
        "home.ping" => "Ping / RTT",
        "home.download" => "Download Speed",
        "home.upload" => "Upload Speed",
        "home.duration" => "Session Duration",
        "home.packet_loss" => "Packet Loss",
        "home.unavailable" => "Unavailable",
        "configs.title" => "Configurations",
        "configs.search" => "Search profiles...",
        "configs.uri_placeholder" => "Paste upn://v1/... configuration link",
        "configs.password_prompt" => "Configuration Password",
        "configs.fingerprint" => "SHA-256 Fingerprint",
        "configs.active_badge" => "Active",
        "configs.cannot_delete_active" => "Cannot delete the currently active profile",
        "settings.title" => "Settings",
        "settings.dns" => "DNS Configuration",
        "settings.dns_auto" => "Automatic",
        "settings.dns_custom" => "Custom",
        "settings.dns_primary_v4" => "Primary IPv4 DNS",
        "settings.dns_secondary_v4" => "Secondary IPv4 DNS",
        "settings.dns_primary_v6" => "Primary IPv6 DNS",
        "settings.dns_secondary_v6" => "Secondary IPv6 DNS",
        "settings.dns_effective" => "Current Effective DNS",
        "settings.language" => "Application Language",
        "settings.mode" => "Connection Mode",
        "settings.mode_proxy" => "System Proxy",
        "settings.mode_tun" => "TUN Mode",
        "settings.mode_proxy_note" => "System Proxy mode only routes applications that honor the system proxy and does not tunnel all UDP traffic.",
        "settings.startup" => "Launch at Windows Startup",
        "settings.minimize_tray" => "Minimize to Tray",
        "settings.auto_reconnect" => "Automatic Reconnection",
        "settings.start_minimized" => "Start Minimized",
        "settings.kill_switch" => "Kill Switch",
        "error.core_not_running" => "UPN Core is not running",
        "error.core_version_mismatch" => "UPN Core protocol version mismatch",
        "error.permission_denied" => "Permission denied; administrator privileges required",
        "error.tunnel_driver_missing" => "Official Wintun driver is missing",
        "error.tunnel_init_failed" => "Failed to initialize TUN adapter",
        "error.invalid_configuration" => "Invalid configuration",
        "error.decryption_failed" => "Decryption failed; incorrect password or corrupted payload",
        "error.unsupported_version" => "Unsupported configuration version",
        "error.transport_unavailable" => "Transport unavailable",
        "error.server_unreachable" => "Server unreachable",
        "error.port_in_use" => "Port is already in use",
        "error.dns_failed" => "Failed to apply DNS configuration",
        "error.route_failed" => "Failed to configure network routes",
        "error.proxy_failed" => "Failed to configure system proxy",
        "error.ipc_failed" => "Failed to communicate with UPN Core",
        "error.io" => "System or I/O error",
        _ => "Unknown",
    }
}
