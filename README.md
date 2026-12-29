<p align="center">
  <img src="assets/upn-logo.png" alt="UPN" width="140">
</p>

<h1 align="center">UPN — Ultimate Private Network</h1>

<p align="center">
  <a href="https://github.com/dashbehrad/UPN-Core/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/dashbehrad/UPN-Core?style=for-the-badge&label=release&color=2f4858"></a>
  <img alt="Platforms" src="https://img.shields.io/badge/platforms-Windows%20%C2%B7%20Linux%20%C2%B7%20Android-0f766e?style=for-the-badge">
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-2f4858?style=for-the-badge"></a>
</p>

<p align="center"><sub>A self-hosted private tunnel — Go core daemon · Rust desktop &amp; terminal clients · Android VPN app</sub></p>

---

UPN is a private tunnel for connecting your devices to an exit server that you operate. It combines a self-hosted server with Windows, command-line, and Android clients.

> **Version 1.0.** This README describes the pinned-TLS release, not earlier builds that still used plaintext tunnel transport. See the [change summary](docs/CHANGELOG.md) for what changed and [Security model](#security-model) for how the tunnel is protected.

## Contents

- [What UPN is](#what-upn-is)
- [Components](#components)
- [Quick start](#quick-start)
- [Clients](#clients) — including [installing the APK on Android](#installing-the-apk-on-android)
- [Transports](#transports)
- [Split tunneling](#split-tunneling)
- [Server administration](#server-administration)
- [Security model](#security-model)
- [Building from source](#building-from-source)
- [Testing and CI](#testing-and-ci)
- [Android release signing and upgrade note](#android-release-signing-and-upgrade-note)
- [Limitations](#limitations)
- [Acknowledgements](#acknowledgements)
- [License](#license)

## What UPN is

Run the UPN server on your VPS, enroll clients, and import the issued profile on each device. Tunnel traffic travels through TLS after the client verifies the server's public-key pin. Desktop and CLI clients expose a local SOCKS5/HTTP proxy; Android can route traffic through its VPN service.

UPN is self-hosted software, not a managed VPN service. You provide and administer the server.

## Components

| Component | What it does |
| --- | --- |
| **Go core (`upnd`)** | Server listeners, TLS transport, tunnel handling, local client proxy, and IPC. |
| **Rust CLI/TUI (`upn`)** | Profile and connection commands, plus server administration and setup wizard. |
| **Windows desktop app** | Graphical client; can use the Windows system proxy. |
| **Android app** | `VpnService` tunnel with per-app routing and profile DNS settings. |
| **Linux CLI/core** | CLI/TUI and local proxy only. Linux releases do not include the GUI, and Linux has no TUN mode or system-proxy integration. |

## Quick start

### 1. Install and configure the server

On a supported Ubuntu/Debian server, download the release installer and checksum manifest, verify the installer, then run the wizard:

```bash
curl -fsSLO https://github.com/dashbehrad/UPN-Core/releases/latest/download/install.sh
curl -fsSLO https://github.com/dashbehrad/UPN-Core/releases/latest/download/checksums.txt
sha256sum --ignore-missing -c checksums.txt
sudo bash install.sh
```

The wizard configures the server, applies firewall rules using the available supported backend (ufw, firewalld, or nftables), creates the TLS key and pin if needed, and prints the server pin. Protect the printed pin and enrollment profile while transferring them to clients.

### 2. Enroll a client and import its profile

Use the wizard or run:

```bash
sudo upn server add-client <name>
```

Transfer the newly issued profile to the intended device using a trusted channel. Import it in the Windows or Android app, or use the CLI profile import command. Do not reuse profiles issued by earlier builds: re-issue them so they carry the server pin and current authentication data.

## Clients

### Windows desktop

Run `UPN-Setup-x64.exe` from the [latest release](https://github.com/dashbehrad/UPN-Core/releases/latest). The installer provides the desktop app, `upn`, and `upnd`. The desktop settings are persisted. Minimize-to-tray and auto-reconnect are supported, and the app can manage the Windows system proxy. The unimplemented kill switch, launch-at-startup, start-minimized, and desktop DNS editing options are not included.

### CLI/TUI on Windows and Linux

Run `upn` without arguments for the terminal UI, or use commands such as:

```bash
upn status
upn connect
upn disconnect
upn profiles
upn import <uri-or-file>
upn diagnose
```

On Linux, `upn` and `upnd` provide a local SOCKS5/HTTP proxy bound to `127.0.0.1`; they do **not** configure a system proxy or create a TUN interface. To print proxy environment exports for the current shell, run:

```bash
upn connect --proxy-env
```

Linux releases ship the CLI (`upn`) and core (`upnd`), not the GUI.

### Android

The Android app connects through pin-verified TLS and protects its tunnel sockets from being routed back into its own VPN. The app itself is not excluded from the VPN. Split-tunnel package selection uses exact package-name matches. After connecting, a self-test asks several independent HTTPS services for the observed egress IP (`ipwho.is`, `api.ipify.org`, `ipv4.api.ipv8.net/get-ip`, `ifconfig.me/ip`, `ipv4.icanhazip.com`, `checkip.amazonaws.com`), discards answers that are not public addresses (such as a carrier-hijacked DNS answer), retries with backoff, and reports the verified IP, or **“handshake only — data path not verified”** when no probe succeeded and no return traffic was seen.

Android profile DNS settings are applied through `VpnService`. The server's handshake advertises the tunnel gateway (`10.88.0.1`) as the DNS server and `upnd` answers DNS inside the tunnel, so name resolution does not depend on the carrier's resolver.

#### Installing the APK on Android

Download `UPN-Android-v1.0.apk` from the [latest release](https://github.com/dashbehrad/UPN-Core/releases/latest) on the phone (or copy it over), then:

1. **Open the downloaded file** from the notification or the Files app.
2. **Allow installs from that app.** Android blocks the first attempt from a browser or file manager with *“For your security, your phone is not allowed to install unknown apps from this source.”* Tap **Settings** on that prompt and turn on **Allow from this source** (the same switch lives under **Settings → Apps → Special app access → Install unknown apps**). Go back and tap the APK again.
3. **Pass the Play Protect prompt.** If Google Play Protect shows *“Unsafe app blocked”* or an unknown-app warning, tap **More details → Install anyway** (some builds offer **Scan app** first; either way the install continues from that screen).
4. **Upgrading an old install.** If a build signed with an earlier random key is installed, uninstall it first (export your profile), then install this APK and import the profile again. Builds signed with the current release key update in place and keep profiles.

**Why the “unknown source” prompt appears.** Android only trusts apps installed from Google Play by default. UPN is distributed directly from GitHub and signed with its own release key, so the phone cannot vouch for the developer through Play and asks you to confirm. It is the operating system's warning about sideloading, not a fault in the APK: the release APK is signed with the same key as earlier builds of this release, has a newer `versionCode` than the previous build, is not debuggable, targets API 34, and carries APK Signature Scheme v2 and v3 signatures. Newer Android versions and Play Protect sometimes show only **Install anyway** (without the **Scan app** shortcut) for a freshly built APK they have not seen before; no code inside the APK can remove this prompt, and the app cannot grant itself the install permission.

## Transports

UPN supports two transports, both TLS-only and both requiring the profile's server pin:

| Transport | Behavior | Typical use |
| --- | --- | --- |
| `wss` | WebSocket inside TLS; default and preferred | TLS/WebSocket traffic, commonly on port 443 |
| `tcp` | UPN1/UPN2 directly inside TLS on the configured `tcp_tls` port | Direct TCP TLS connection |

There is no QUIC or UDP transport. The legacy `quic_port` configuration name refers to a **TCP** listener; it does not enable QUIC or UDP. Plaintext tunnel connections are rejected.

## Split tunneling

Split tunneling controls which applications use the tunnel where supported by the client. Android matches selected applications by exact package name; it does not use partial-name matching. Android DNS settings in a profile are applied by Android's `VpnService` only. Desktop DNS editing and Linux TUN routing are not supported.

## Server administration

The server wizard applies firewall rules through the available ufw, firewalld, or nftables backend and prints the server pin. The tunnel subnet is `10.88.0.0/24` (IPv6: `fd88::/64`). `/dev/net/tun` is managed as `0660 root:upn` through tmpfiles.d rather than made world-writable, and the systemd unit is hardened. `/etc/upn` and the files the wizard writes belong to `root:upn` (`0750` directories, `0640` files, `0770` for `/etc/upn/certs`) so the unprivileged `upn` service account can read its config and write its TLS material. `upnd` also answers DNS inside the tunnel on the tunnel gateway address (`10.88.0.1`), forwarding queries to the public resolvers in `dns_resolvers` (with `1.1.1.1` and `9.9.9.9` as fallbacks and DNS-over-HTTPS as a last resort), so clients do not depend on their carrier's DNS.

Common commands:

```bash
sudo upn server status
sudo upn server clients
sudo upn server add-client <name>
sudo upn server revoke-client <client_id>
sudo upn server uninstall
sudo upn server uninstall --purge
```

To rotate a client's credential/profile, enroll a replacement with `add-client`, securely deliver the new profile, confirm it works, then revoke the old client. Server key/pin rotation is different: it changes the server identity clients trust and requires profiles with the new pin to be distributed securely.

`upn server uninstall` removes the service, unit, binaries, sysctl/tmpfiles drop-ins, and UPN firewall rules. Add `--purge` to also remove `/etc/upn` and the `upn` system user. Back up configuration and client records before purging.

## Security model

Each server keeps one TLS key pair under `/etc/upn/certs`. It is generated at first start only if absent, and reused across restarts. The server writes a pin to `/etc/upn/certs/server.pin`: base64-encoded SHA-256 of the certificate's DER SubjectPublicKeyInfo (SPKI). Issued profiles include the optional `server_pin` field; for this release, clients require it and fail closed if it is absent or does not match.

Both supported transports use TLS. The server rejects plaintext tunnel connections; it does not provide unauthenticated TLS or accept legacy client records without `auth_token_sha256`. The client's bearer auth token is sent only inside the TLS channel, after pin verification. The pin lets the client detect a server presenting a different key; TLS protects the connection against passive observation and in-transit modification when that key matches.

A pin is not mutual key-based client authentication and does not protect a compromised client or server. There is no client public-key authentication yet; client identity uses a token inside pinned TLS. Forward secrecy depends on the TLS implementation and configuration, not on the pin itself. Pin distribution and rotation require care: the pin arrives with the profile, so obtain the profile through a trusted channel. Old profiles without a pin must be re-issued with `upn server add-client` or the server wizard. See [Security Model](docs/SECURITY_MODEL.md) for details.

## Building from source

Prerequisites include Go 1.23+, stable Rust (edition 2021), and the Android SDK/Gradle toolchain for Android builds.

```bash
# Go core
cd core/go
go test ./...
go build -o ../../bin/upnd ./cmd/upnd

# Rust workspace (from repository root)
cargo build --release
cargo test --workspace

# Android (from apps/android)
gradle testDebugUnitTest assembleDebug
```

The Linux distribution provides the CLI and core, not the GUI. Windows desktop functionality is built for Windows; do not infer a Linux GUI or TUN feature from the shared Rust workspace.

## Testing and CI

On every push and pull request, CI runs Go tests with the race detector, `go vet` and `gofmt` checks; Rust formatting, clippy and tests; Android unit tests and a debug build; and shell checks. These are automated checks, not substitutes for testing on physical Android devices, Windows hosts, and real networks.

## Android release signing and upgrade note

Release APKs are signed using a stable keystore held in GitHub Actions secrets. APKs from earlier releases that used a randomly generated signing key cannot be updated in place with the stable-key APK. **Export your profile, uninstall the earlier app, install the new APK, and import the profile again.**

Each release APK is signed with APK Signature Scheme v2 and v3 (the Android Gradle Plugin does not add a v1 JAR signature for `minSdk` 24+, and this app targets Android 8.0+). The release certificate is:

```text
Subject:       CN=UPN, OU=UPN, O=UPN, C=IR
SHA-256:       8D:01:E4:2A:ED:04:78:A2:20:B6:00:29:BF:02:08:1B:C9:4E:8B:EB:57:CF:DB:38:A8:78:F5:17:AD:23:A4:07
```

To check a downloaded APK (requires Android build-tools): `apksigner verify --verbose --print-certs UPN-Android-v1.0.apk`.

Pushing a `v*` tag runs the release workflow, which needs these repository secrets (Settings → Secrets and variables → Actions):

| Secret | Value |
| --- | --- |
| `UPN_KEYSTORE_BASE64` | Base64 of the release keystore file (`.jks`) |
| `UPN_KEYSTORE_PASSWORD` | Keystore password |
| `UPN_KEY_ALIAS` | Key alias inside the keystore |
| `UPN_KEY_PASSWORD` | Password of that key |

Create the keystore once with `keytool -genkeypair -keystore upn-release.jks -alias upn -keyalg RSA -keysize 2048 -validity 10000` (keep a safe backup: every future update must be signed with the same keystore), then encode it with `base64 -w0 upn-release.jks`. If any of the four secrets is missing, the release workflow fails before building the APK.

## Limitations

- Linux has no TUN mode or system-proxy integration; use the local SOCKS5/HTTP proxy and `upn connect --proxy-env`.
- There is no QUIC or UDP transport. `quic_port` is a legacy name for a TCP listener.
- Profile DNS settings are applied on Android only; desktop DNS editing is not available.
- Client authentication is token-based inside pin-verified TLS. Mutual client key authentication is not implemented.
- Old profiles without a `server_pin` must be re-issued by the server.
- Android always asks for confirmation before installing an APK that did not come from Google Play; see [Installing the APK on Android](#installing-the-apk-on-android).

## Acknowledgements

Thanks to [DrAlanK/Alan-RIP-Dpi-Windows](https://github.com/DrAlanK/Alan-RIP-Dpi-Windows) for DPI-evasion research and techniques.

Thanks to [2dust/v2rayNG](https://github.com/2dust/v2rayNG) for Android VPN/tunnel settings design.

## License

Licensed under the [Apache-2.0](LICENSE) License.
