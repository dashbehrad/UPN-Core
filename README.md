# UPN-Core — Ultimate Private Network

[English](#english) | [فارسی](#فارسی)

---

<a id="english"></a>

## English

**UPN-Core** is the core platform for **UPN (Ultimate Private Network)** — a modular private network and encrypted tunneling system featuring a Go core daemon (`upnd`), Rust desktop and terminal applications (`iced` GUI and `ratatui` TUI/CLI), and authenticated local IPC and configuration protocols.

### Features

- **Go Core Daemon (`upnd`)**: Manages network transport (`quic`, `tcp_tls`, `ws_tls`, `relay`), tunneling (`system_proxy` and `tun` modes), DNS configuration, encrypted profile storage, and real-time metrics/diagnostics.
- **Desktop GUI (`apps/desktop`)**: Cross-platform desktop client built in Rust with `iced`, supporting `en-US` and `fa-IR` (RTL) localization.
- **CLI & TUI (`apps/terminal`)**: Full-featured command-line interface and interactive terminal UI (`ratatui`) for client connections, diagnostics, and Ubuntu/Debian server administration.
- **Encrypted Configuration Protocol (`upn://v1/`)**: Password-protected configuration envelopes using **Argon2id** key derivation, **XChaCha20-Poly1305** AEAD encryption with bound AAD, and deterministic **SHA-256** canonical payload fingerprints.
- **Authenticated Local IPC (`v1`)**: Newline-delimited JSON (NDJSON) over Unix Domain Sockets (`/run/upn/upnd.sock` or `$XDG_RUNTIME_DIR/upn/upnd.sock`) on Linux and Named Pipes (`\\.\pipe\upn-core-v1`) on Windows, protected by a 256-bit bearer token (`upn-ipc.token`).

### Repository Structure

```text
UPN-Core/
├── core/go/                 # Go core daemon (upnd), controller, transport, tunnel, DNS, IPC
├── apps/
│   ├── shared/              # Shared Rust crate (config, crypto, IPC client, localization, models)
│   ├── desktop/             # Desktop GUI client (iced) with en-US & fa-IR localization
│   └── terminal/            # CLI & TUI (clap + ratatui) + server management wizard
├── protocol/
│   ├── configuration/v1.md  # upn://v1/ encrypted URI & canonical JSON specification
│   └── ipc/v1.md            # Local IPC v1 transport, auth, and operations specification
├── server/
│   ├── installer/install.sh # Ubuntu/Debian pre-flight installer script
│   └── service/             # systemd unit file (upn-server.service)
└── packaging/
    ├── debian/              # Debian packaging metadata (control, postinst)
    └── windows/             # Windows Inno Setup script (upn.iss)
```

### Prerequisites

- **Go** 1.23+
- **Rust** toolchain (`cargo`, edition 2021)
- **Linux Server (optional)**: Ubuntu or Debian with `systemd` and `/dev/net/tun`

### Building from Source

#### 1. Build & Test the Go Core Daemon (`upnd`)

```bash
cd core/go
go test ./...
go build -o ../../bin/upnd ./cmd/upnd
```

#### 2. Build the Rust Workspace (CLI/TUI & Desktop)

```bash
cargo build --release
```

### Usage

#### Start the Core Daemon

```bash
./bin/upnd
```

#### Client CLI & TUI (`upn`)

Run `upn` with no arguments to launch the interactive TUI, or use subcommands:

```bash
upn status                  # Print connection status
upn connect                 # Connect using the active profile
upn disconnect              # Disconnect safely and restore DNS/routes
upn profiles                # List imported profiles
upn import <uri-or-file>    # Import a upn://v1/... URI or .upn file
upn diagnose                # Run IPC, Core, DNS, tunnel, and endpoint checks
upn version                 # Print application and Core versions
upn gui                     # Launch the graphical interface
```

#### Server Administration (Ubuntu / Debian)

**One-click install** (downloads, builds, installs `upnd`/`upn` and the `systemd` service, then launches the interactive setup wizard):

```bash
curl -fsSL https://raw.githubusercontent.com/dashbehrad/UPN-Core/main/server/installer/install.sh | sudo bash
```

Or run the installer manually from a local clone:

```bash
sudo bash server/installer/install.sh
```

Additional server commands:

```bash
upn server status
upn server clients
upn server add-client <name>
upn server revoke-client <client_id>
upn server uninstall
```

### License

Licensed under the **Apache-2.0** License.

---

<a id="فارسی"></a>

<div dir="rtl">

## فارسی

**UPN-Core** هسته مرکزی پروژه **UPN (شبکه خصوصی امن)** است؛ یک سامانه ماژولار برای شبکه خصوصی و تانل رمزنگاری‌شده که شامل سرویس هسته به زبان Go (`upnd`)، برنامه‌های دسکتاپ و ترمینال به زبان Rust (رابط گرافیکی `iced` و رابط متنی/خط فرمان `ratatui`) و پروتکل‌های احراز هویت‌شده IPC محلی و پیکربندی است.

### ویژگی‌ها

- **سرویس هسته Go (`upnd`)**: مدیریت لایه‌های انتقال (`quic`، `tcp_tls`، `ws_tls`، `relay`)، تانل (`system_proxy` و `tun`)، تنظیمات DNS، ذخیره‌سازی رمزنگاری‌شده پروفایل‌ها و سنجش وضعیت و عیب‌یابی لحظه‌ای.
- **رابط گرافیکی دسکتاپ (`apps/desktop`)**: کلاینت دسکتاپ ساخته‌شده با Rust و `iced` همراه با پشتیبانی از زبان‌های فارسی (`fa-IR` راست‌به‌چپ) و انگلیسی (`en-US`).
- **خط فرمان و رابط ترمینال (`apps/terminal`)**: ابزار CLI کامل و رابط تعاملی ترمینال (TUI) برای اتصال، عیب‌یابی شبکه و مدیریت سرور اوبونتو/دبیان.
- **پروتکل پیکربندی رمزنگاری‌شده (`upn://v1/`)**: بسته‌بندی امن تنظیمات با گذرواژه از طریق **Argon2id**، رمزنگاری **XChaCha20-Poly1305** با داده همراه (AAD) و اثر انگشت یکسان **SHA-256** روی JSON استاندارد.
- **پروتکل IPC محلی احراز هویت‌شده (`v1`)**: ارتباط NDJSON روی Unix Domain Socket در لینوکس (`/run/upn/upnd.sock` یا `$XDG_RUNTIME_DIR/upn/upnd.sock`) و Named Pipe در ویندوز (`\\.\pipe\upn-core-v1`) با توکن ۲۵۶ بیتی (`upn-ipc.token`).

### ساختار مخزن

</div>

```text
UPN-Core/
├── core/go/                 # سرویس هسته Go (upnd)، کنترلر، انتقال، تانل، DNS و IPC
├── apps/
│   ├── shared/              # کتابخانه مشترک Rust (پیکربندی، رمزنگاری، کلاینت IPC، بومی‌سازی)
│   ├── desktop/             # برنامه دسکتاپ (iced) با پشتیبانی از فارسی و انگلیسی
│   └── terminal/            # ابزار خط فرمان و TUI + ویزارد نصب و مدیریت سرور
├── protocol/
│   ├── configuration/v1.md  # مشخصات پروتکل پیکربندی رمزنگاری‌شده upn://v1/
│   └── ipc/v1.md            # مشخصات پروتکل IPC محلی نسخه ۱
├── server/
│   ├── installer/install.sh # اسکریپت پیش‌نیاز نصب سرور روی اوبونتو/دبیان
│   └── service/             # فایل سرویس systemd (upn-server.service)
└── packaging/
    ├── debian/              # فایل‌های بسته‌بندی دبیان
    └── windows/             # اسکریپت نصب ویندوز (upn.iss)
```

<div dir="rtl">

### پیش‌نیازها

- **Go** نسخه 1.23 یا بالاتر
- ابزارهای **Rust** (`cargo`، ویرایش 2021)
- **سرور لینوکس (اختیاری)**: اوبونتو یا دبیان دارای `systemd` و دستگاه `/dev/net/tun`

### ساخت از سورس (Build)

#### ۱. ساخت و تست سرویس هسته Go (`upnd`)

</div>

```bash
cd core/go
go test ./...
go build -o ../../bin/upnd ./cmd/upnd
```

<div dir="rtl">

#### ۲. ساخت پروژه Rust (CLI/TUI و دسکتاپ)

</div>

```bash
cargo build --release
```

<div dir="rtl">

### نحوه استفاده

#### اجرای سرویس هسته

</div>

```bash
./bin/upnd
```

<div dir="rtl">

#### استفاده از خط فرمان و رابط ترمینال (`upn`)

اجرای `upn` بدون آرگومان، رابط تعاملی ترمینال (TUI) را باز می‌کند. دستورات خط فرمان:

</div>

```bash
upn status                  # نمایش وضعیت اتصال
upn connect                 # اتصال با پروفایل انتخاب‌شده
upn disconnect              # قطع امن اتصال و بازگردانی DNS و مسیرها
upn profiles                # نمایش فهرست کانفیگ‌ها
upn import <uri-or-file>    # افزودن کانفیگ از لینک upn://v1/... یا فایل .upn
upn diagnose                # اجرای بررسی‌های IPC، هسته، DNS، تانل و سرور
upn version                 # نمایش نسخه برنامه و هسته
upn gui                     # باز کردن رابط گرافیکی
```

<div dir="rtl">

#### مدیریت سرور (اوبونتو / دبیان)

**نصب تک‌کلیکی** (دریافت سورس، ساخت و نصب `upnd` و `upn`، نصب سرویس `systemd` و اجرای خودکار ویزارد تنظیمات):

</div>

```bash
curl -fsSL https://raw.githubusercontent.com/dashbehrad/UPN-Core/main/server/installer/install.sh | sudo bash
```

<div dir="rtl">

یا اجرای دستی اسکریپت از مخزن محلی:

</div>

```bash
sudo bash server/installer/install.sh
```

<div dir="rtl">

سایر دستورات مدیریت سرور:

</div>

```bash
upn server status
upn server clients
upn server add-client <name>
upn server revoke-client <client_id>
upn server uninstall
```

<div dir="rtl">

### مجوز (License)

این پروژه تحت مجوز **Apache-2.0** منتشر شده است.

</div>
