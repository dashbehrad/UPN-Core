<p align="center">
  <img src="assets/upn-logo.png" alt="UPN — Ultimate Private Network" width="150" />
</p>

<h1 align="center">UPN — Ultimate Private Network</h1>

<p align="center">
  <strong>A private, censorship-resistant tunnel with native clients for Windows, Linux and Android,<br/>plus a one-command self-hosted exit server.</strong>
</p>

<p align="center">
  <img alt="Version" src="https://img.shields.io/badge/version-1.0.0-0ea5e9?style=for-the-badge" />
  <img alt="Platforms" src="https://img.shields.io/badge/platforms-Windows%20%7C%20Linux%20%7C%20Android-111827?style=for-the-badge" />
  <img alt="Go" src="https://img.shields.io/badge/Go-1.23%2B-00ADD8?style=for-the-badge&logo=go&logoColor=white" />
  <img alt="Rust" src="https://img.shields.io/badge/Rust-2021-DEA584?style=for-the-badge&logo=rust&logoColor=white" />
  <img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-22c55e?style=for-the-badge" />
</p>

---

## Table of Contents

| Section | What you will find |
| --- | --- |
| [Highlights](#highlights) | What UPN can do |
| [Download](#download) | Desktop, Android and server artifacts |
| [Quick Start](#quick-start) | Install the server and connect a client |
| [Split Tunneling](#split-tunneling) | All apps, selected apps, smart `.ir` bypass |
| [DPI Evasion](#dpi-evasion) | OOB injection and ClientHello vectors |
| [Transports](#transports) | TCP, WSS (TLS WebSocket) and fallbacks |
| [Android App](#-android-app) | Setup, diagnostics and **force uninstall** |
| [Windows App](#-windows-app) | Install, cleanup and **force uninstall** |
| [Server](#-server-ubuntu--debian) | Install, update and **force uninstall** |
| [CLI & TUI](#cli--tui) | Terminal commands |
| [Troubleshooting](#troubleshooting) | Fixes for common issues |
| [Building from Source](#building-from-source) | Compile everything yourself |
| [Architecture](#architecture) | Repository layout |

---

## Highlights

<table>
<tr>
<td width="50%" valign="top">

### Secure by design
- **UPN1** relay over **TCP** or **WSS (TLS WebSocket)**
- **UPN2** raw IPv4 tunnel for Android VPN
- **DPI evasion** via TCP urgent-byte injection
- **Authenticated IPC** with 256-bit bearer token
- **Encrypted profiles** (`upn://v1/`) with Argon2id + XChaCha20-Poly1305

</td>
<td width="50%" valign="top">

### Built for every day
- **Split tunneling** with 3 modes
- **Smart bypass** for `.ir` domains, Iranian IPs and apps
- **System proxy** and **TUN** modes on desktop
- **Android VPN** with per-app routing
- **WSS (TLS) default**: works on port 443 when QUIC/UDP is blocked
- **Diagnostics**: DNS, endpoint, MTU, egress IP

</td>
</tr>
</table>

---

## Download

Latest release: **[github.com/dashbehrad/UPN-Core/releases/latest](https://github.com/dashbehrad/UPN-Core/releases/latest)**

| Platform | Artifact | Notes |
| --- | --- | --- |
| Android 8.0+ | [`UPN-Android-v1.0.0.apk`](https://github.com/dashbehrad/UPN-Core/releases/latest/download/UPN-Android-v1.0.0.apk) | System VPN, UPN2 raw IPv4 tunnel |
| Windows x64 | [`UPN-Setup-x64.exe`](https://github.com/dashbehrad/UPN-Core/releases/latest/download/UPN-Setup-x64.exe) | Desktop GUI + core daemon (`upnd`) |
| Linux amd64 | [`upn-linux-amd64`](https://github.com/dashbehrad/UPN-Core/releases/latest/download/upn-linux-amd64) · [`upnd-linux-amd64`](https://github.com/dashbehrad/UPN-Core/releases/latest/download/upnd-linux-amd64) | CLI/TUI + core daemon |
| Linux arm64 | [`upn-linux-arm64`](https://github.com/dashbehrad/UPN-Core/releases/latest/download/upn-linux-arm64) · [`upnd-linux-arm64`](https://github.com/dashbehrad/UPN-Core/releases/latest/download/upnd-linux-arm64) | CLI/TUI + core daemon |
| Server | [`install.sh`](https://github.com/dashbehrad/UPN-Core/releases/latest/download/install.sh) | Ubuntu / Debian one-click installer |
| Integrity | [`checksums.txt`](https://github.com/dashbehrad/UPN-Core/releases/latest/download/checksums.txt) | SHA-256 for every asset |

---

## Quick Start

### 1. Server (Ubuntu / Debian)

```bash
curl -fsSLO https://github.com/dashbehrad/UPN-Core/releases/latest/download/install.sh
curl -fsSLO https://github.com/dashbehrad/UPN-Core/releases/latest/download/checksums.txt
sha256sum --ignore-missing -c checksums.txt
sudo bash install.sh
```

> Piped execution (`curl ... | sudo bash`) is refused on purpose.
> The installer verifies every file against `checksums.txt`, installs `upnd` and the
> `upn-server.service` systemd unit, then runs the 3-step interactive setup wizard.

### 2. Client

1. Install the Android APK and/or the Windows installer.
2. Copy the `upn://v1/...` configuration URI and export password from the server wizard.
3. Import the profile (Android: **Configurations → Import profile**).
4. Tap **Connect** and accept the VPN request.

> **Important for Android:** the server must run the **latest `upnd`**. The Android VPN uses
> the UPN2 raw-IPv4 tunnel, which depends on the server's TUN device, IPv4 forwarding and
> NAT. Update the server with the installer above (or restart `upn-server` after updating).

---

## Split Tunneling

Available in **Settings → Split Tunneling** on Windows, Linux desktop and Android.

| Mode | Behaviour |
| --- | --- |
| **Tunnel all apps** | Everything uses the UPN tunnel (default) |
| **Tunnel only selected apps** | Only the apps you pick use the tunnel; other apps connect directly. Windows/Linux: comma-separated process names; Android: app picker |
| **Smart tunneling** | Bypasses `.ir` domains, Iranian IPv4 ranges (1,752 collapsed RIPE NCC prefixes) and known Iranian apps; everything else goes through UPN |

- On Android 13+ smart mode also calls `VpnService.Builder.excludeRoute()` for Iranian IP
  ranges; on older Android versions known Iranian apps are excluded from the VPN.
- In **Tunnel only selected apps** mode, Android also offers **Bypass selected apps**
  (like v2rayNG's per-app bypass): selected apps skip the VPN and every other app is
  tunneled.
- Windows/Linux smart mode applies the bypass in the local proxy (per-connection process
  detection + domain/IP checks).

### Android tunnel settings (v2rayNG-inspired)

Inside the existing **Settings → Tunnel Defaults** card (no UI redesign):

| Setting | Behaviour |
| --- | --- |
| **MTU override** | Optional 1280–1500 MTU for the VPN interface; clamped to the server-provided MTU and applied on next connect |
| **Bypass LAN** | Default on. Uses v2rayNG's public route list so private/local IPv4 and IPv6 ranges stay on the physical network; IPv6 global unicast still goes through the VPN with fast ICMPv6 fallback |
| **Bypass selected apps** | Per-app bypass mode from v2rayNG (tunnel everything else) |
| **Always-on VPN** | Service handles Android always-on restarts (`null` / `VpnService.SERVICE_INTERFACE` intents, `START_STICKY`) and declares `SUPPORTS_ALWAYS_ON` |
| **Metered** | VPN is marked unmetered and inherits the underlying network's metered state (`setMetered(false)`) |

---

## DPI Evasion

The desktop core relay and the Android VPN split the first TLS ClientHello at SNI-aware
boundaries and inject TCP urgent (`MSG_OOB` / `sendUrgentData`) bytes so SNI-based DPI
loses sync while the server still receives an intact stream (inspired by
[Alan-RIP-Dpi-Windows](https://github.com/DrAlanK/Alan-RIP-Dpi-Windows)).

Selectable vectors: `auto`, `off`, `sni-oob`, `sni-tag-oob`, `cipher-oob`, `double-oob`,
`triple-records`, `fibonacci-records`, `micro-fragments`, `preamble-burst`.

---

## Transports

| Transport | Wire format | Default | Notes |
| --- | --- | --- | --- |
| **WSS** (`wss`) | TLS WebSocket `wss://host:port/upn` | **Yes** | Encrypted outer TLS stream; ideal for networks that block QUIC/UDP or inspect plain WebSocket. Clients try the `:443` endpoint first. |
| **TCP** (`tcp`) | Raw UPN1/UPN2 over TCP | No | Maximum compatibility fallback. |

- The server sniffs the first byte on every tunnel port (443, 8443, configured ports):
  TLS handshake → WSS, `GET ` → plain WebSocket, other → plain UPN1/UPN2. All three
  protocols share the same port.
- TLS uses `tls_cert_path`/`tls_key_path` when present; otherwise `upnd` generates a
  self-signed certificate at startup automatically.
- Legacy `ws` settings are accepted and upgraded to WSS.

---

## 🤖 Android App

**Package:** `network.upn.android` · **Requires:** Android 8.0+ (API 26+)

### Install / update

```bash
adb install -r UPN-Android-v1.0.0.apk
```

Or copy the APK to the device and open it (allow installation from unknown sources).

### Force uninstall (clean removal)

> Use this when an old or broken build is stuck, the VPN keeps showing connected with no
> traffic, or you want a completely fresh install (this also clears saved profiles and
> preferences).

**With adb (recommended):**

```bash
# Force uninstall the release and debug builds (removes app data too)
adb uninstall network.upn.android
adb uninstall network.upn.android.debug

# If the app was installed for another user profile:
adb shell pm uninstall --user 0 network.upn.android

# Verify nothing is left
adb shell pm list packages | grep -i upn
```

**Clean reinstall after force uninstall:**

```bash
adb install UPN-Android-v1.0.0.apk
```

**On the device without a computer:**

1. **Settings → Apps → UPN → Uninstall** (and **Force stop** first if it is running).
2. Remove the VPN profile if Android asks: **Settings → Network & internet → VPN → UPN → Forget**.
3. Reinstall the latest APK and import your configuration again.

### Troubleshooting Android

| Symptom | What to do |
| --- | --- |
| Connected, notification shows the tunnel, but apps have no internet | Update the **server** first: re-run the installer on the server, then `sudo systemctl restart upn-server`. The Android tunnel needs the latest `upnd` TUN fix. |
| Still broken after updating | Force uninstall the APK (commands above), reinstall, then capture logs while connecting: `adb logcat -c && adb logcat -s UpnVpnService` |
| App disconnects with "server is not returning any traffic" | The client sent packets but got no replies for 10 s — almost always an outdated server `upnd` or blocked server ports (TCP `8443`/`443`). |
| QUIC/UDP is blocked (e.g. Iran) | Use the default **WSS (TLS)** transport. The client prefers `:443` and tries all imported endpoints. Update the server so TLS/WSS is enabled. |

Useful server checks:

```bash
systemctl status upn-server --no-pager
journalctl -u upn-server -n 80 --no-pager
sysctl net.ipv4.ip_forward          # must be 1
sudo iptables -t nat -S POSTROUTING | grep 10.88
sudo ip link show upn-srv0
```

---

## 🪟 Windows App

**Installer:** `UPN-Setup-x64.exe` (installs to `C:\Program Files\UPN`, includes `upnd.exe`, `upn.exe`, `wintun.dll`)

### Install / update

Run `UPN-Setup-x64.exe` as administrator. The installer stops any running `upn-desktop.exe`
and `upnd.exe` before replacing files.

### Force uninstall (clean removal)

Run **Command Prompt as Administrator**:

```cmd
taskkill /F /IM upn-desktop.exe 2>nul
taskkill /F /IM upnd.exe 2>nul
if exist "%ProgramFiles%\UPN\unins000.exe" "%ProgramFiles%\UPN\unins000.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
rmdir /S /Q "%ProgramFiles%\UPN" 2>nul
rmdir /S /Q "%LOCALAPPDATA%\UPN" 2>nul
reg delete "HKCR\upn" /f 2>nul
reg delete "HKCR\.upn" /f 2>nul
reg delete "HKCR\UPNConfigFile" /f 2>nul
```

Or the same in **PowerShell (Administrator)**:

```powershell
Get-Process upn-desktop, upnd -ErrorAction SilentlyContinue | Stop-Process -Force
$unins = "$env:ProgramFiles\UPN\unins000.exe"
if (Test-Path $unins) { Start-Process $unins -ArgumentList "/VERYSILENT","/SUPPRESSMSGBOXES","/NORESTART" -Wait }
Remove-Item "$env:ProgramFiles\UPN", "$env:LOCALAPPDATA\UPN" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item "HKCR:\upn", "HKCR:\.upn", "HKCR:\UPNConfigFile" -Recurse -Force -ErrorAction SilentlyContinue
```

**Clean reinstall:** run `UPN-Setup-x64.exe` again and re-import your profile.

---

## 🐧 Server (Ubuntu / Debian)

### Install / update

```bash
curl -fsSLO https://github.com/dashbehrad/UPN-Core/releases/latest/download/install.sh
curl -fsSLO https://github.com/dashbehrad/UPN-Core/releases/latest/download/checksums.txt
sha256sum --ignore-missing -c checksums.txt
sudo bash install.sh
```

Or from a local clone:

```bash
sudo bash server/installer/install.sh
```

### Server administration

| Command | Purpose |
| --- | --- |
| `upn server status` | Service, port and tunnel status |
| `upn server clients` | List enrolled clients |
| `upn server add-client <name>` | Enroll a new client |
| `upn server revoke-client <client_id>` | Revoke a client |
| `upn server uninstall` | Guided uninstall |

### Force uninstall (clean removal)

> This removes **everything**, including `/etc/upn/server.json` and `clients.json`.
> Back up `/etc/upn` first if you want to keep enrolled clients.

```bash
# Stop and remove the service + binaries + config
sudo systemctl disable --now upn-server 2>/dev/null || true
sudo rm -f  /usr/local/bin/upn /usr/local/bin/upnd
sudo rm -f  /etc/systemd/system/upn-server.service
sudo rm -f  /etc/sysctl.d/99-upn-forward.conf
sudo rm -rf /etc/upn /run/upn
sudo systemctl daemon-reload
sudo systemctl reset-failed 2>/dev/null || true

# Clean up tunnel interface and firewall rules created by upnd
sudo ip link del upn-srv0 2>/dev/null || true
sudo iptables -t nat -D POSTROUTING -s 10.88.0.0/24 -j MASQUERADE 2>/dev/null || true
sudo iptables -D FORWARD -s 10.88.0.0/24 -j ACCEPT 2>/dev/null || true
sudo iptables -D FORWARD -d 10.88.0.0/24 -j ACCEPT 2>/dev/null || true
```

**Clean reinstall:** run the installer command above again.

---

## CLI & TUI

Run `upn` with no arguments for the interactive TUI, or use subcommands:

```bash
upn status                  # Connection status
upn connect                 # Connect with the active profile
upn disconnect              # Disconnect and restore DNS/routes
upn profiles                # List imported profiles
upn import <uri-or-file>    # Import a upn://v1/... URI or .upn file
upn diagnose                # IPC, core, DNS, tunnel and endpoint checks
upn version                 # App and core versions
upn gui                     # Launch the graphical interface
```

---

## Troubleshooting

<details>
<summary><strong>Windows: desktop app cannot reach the core daemon</strong></summary>

The installer runs `upnd.exe` as the interactive user (not elevated) so its IPC named pipe
is reachable by the desktop app. If you launched `upnd.exe` manually as Administrator,
close it and start it from **Start → UPN** instead.
</details>

<details>
<summary><strong>Android: VPN connected but apps have no internet</strong></summary>

1. Update the **server** to the latest release (`sudo bash install.sh`) and confirm
   `systemctl status upn-server` is active.
2. Force uninstall and reinstall the Android APK (see the [Android App](#-android-app) section).
3. Check `journalctl -u upn-server -n 100 --no-pager` for `raw tunnel client ... connected`.
4. Capture phone logs: `adb logcat -s UpnVpnService`.
</details>

<details>
<summary><strong>Server: Android tunnel connects but no return traffic</strong></summary>

Make sure the server filesystem allows `/dev/net/tun` and capability `CAP_NET_ADMIN`.
The systemd unit already sets `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE`
and `ExecStartPre=+` enables IPv4 forwarding. Verify:

```bash
ls -l /dev/net/tun
systemctl cat upn-server | grep -E 'AmbientCapabilities|ExecStartPre|ProtectSystem'
cat /proc/sys/net/ipv4/ip_forward
```
</details>

<details>
<summary><strong>DPI vector selection</strong></summary>

Change the vector in **Settings → DPI Evasion** on desktop/Android and reconnect. Use
`off` for testing; `auto` is recommended on filtered networks.
</details>

---

## Building from Source

### Prerequisites

| Tool | Version |
| --- | --- |
| Go | 1.23+ |
| Rust | stable (edition 2021) |
| Android SDK | API 34 (for APK) |
| Linux server | Ubuntu/Debian, systemd, `/dev/net/tun` |

### Go core daemon

```bash
cd core/go
go test ./...
go build -o ../../bin/upnd ./cmd/upnd
```

### Rust workspace (desktop + CLI/TUI)

```bash
cargo build --release
```

### Android APK

```bash
cd apps/android
gradle assembleDebug
gradle assembleRelease   # set UPN_KEYSTORE_PATH, UPN_KEYSTORE_PASSWORD,
                         # UPN_KEY_ALIAS, UPN_KEY_PASSWORD to sign
```

The release workflow builds and signs all artifacts automatically on tags.

---

## Architecture

```text
UPN-Core/
├── assets/                  # Logo and shared assets
├── core/go/                 # Go core daemon (upnd), controller, transport, TUN/DNS, IPC
├── apps/
│   ├── shared/              # Shared Rust crate (crypto, IPC client, models, i18n)
│   ├── desktop/             # Desktop GUI (iced)
│   ├── terminal/            # CLI & TUI (clap + ratatui) + server wizard
│   └── android/             # Android VpnService client (Java)
├── protocol/
│   ├── configuration/v1.md  # upn://v1/ encrypted URI + canonical JSON spec
│   └── ipc/v1.md            # Local IPC v1 operations
├── server/
│   ├── installer/install.sh # Ubuntu/Debian installer
│   └── service/             # systemd unit (upn-server.service)
└── packaging/
    ├── debian/              # Debian packaging metadata
    └── windows/             # Inno Setup script (upn.iss)
```

**Transports:** TCP (`tcp`) and TLS WebSocket (`wss`, default) are selectable in client
settings; both share the same authenticated UPN1/UPN2 protocol. The server sniffs
TLS/WS/plain connections on the configured `quic_port`, `tcp_tls_port` and `ws_port`.

---

## Acknowledgements

Thanks to [DrAlanK/Alan-RIP-Dpi-Windows](https://github.com/DrAlanK/Alan-RIP-Dpi-Windows)
for the DPI-evasion research and techniques.

Thanks to [2dust/v2rayNG](https://github.com/2dust/v2rayNG) for its Android VPN/tunnel
settings design — Bypass LAN public route list, per-app bypass mode, VPN MTU override,
`setMetered(false)` and always-on VPN handling were adapted for the UPN Android client.

## License

Licensed under the [Apache-2.0](LICENSE) License.
