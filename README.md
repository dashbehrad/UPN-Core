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

> **Version 1.0, WebRTC-only.** The tunnel runs over WebRTC (DTLS over a single UDP port) using `upn://v2/...` profiles. The earlier TLS/WebSocket transports, the DPI transport controls and the `upn://v1` profile format were removed; a v1 profile now fails with a message to reissue it from the server. See the [migration note](docs/MIGRATION_V1_TO_V2.md) and the [change summary](docs/CHANGELOG.md).

## Contents

- [What UPN is](#what-upn-is)
- [Components](#components)
- [Quick start](#quick-start)
- [Clients](#clients) — including [installing the APK on Android](#installing-the-apk-on-android)
- [Transport](#transport)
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

Run the UPN server on your VPS, enroll clients, and import the issued `upn://v2/...` profile on each device. The client opens a WebRTC session to the server's UDP port: the server's DTLS certificate fingerprint is pinned by the profile, and the session is authenticated inside the encrypted channel before any traffic is forwarded. On Windows the desktop client routes traffic through a TUN interface by default (falling back to the system proxy if the TUN adapter cannot be activated); Linux and the CLI expose a local SOCKS5/HTTP proxy; Android routes traffic through its `VpnService`.

UPN is self-hosted software, not a managed VPN service. You provide and administer the server.

## Components

| Component | What it does |
| --- | --- |
| **Go core (`upnd`)** | Server UDP/WebRTC listener, tunnel handling (TUN, DNS, TCP streams), local client proxy, Windows TUN adapter, Android bridge, and IPC. |
| **Rust CLI/TUI (`upn`)** | Profile and connection commands, plus server administration and setup wizard. |
| **Windows desktop app** | Graphical client; TUN mode by default for `upn://v2` profiles, with automatic fallback to System Proxy. |
| **Android app** | `VpnService` tunnel over WebRTC (IPv4-only interface, MTU 1100), per-app routing and profile DNS settings. |
| **Linux CLI/core** | CLI/TUI and local SOCKS5/HTTP proxy. Linux releases do not include the GUI, and Linux has no TUN mode or system-proxy integration. |

## Quick start

### 1. Install and configure the server

On a supported Ubuntu/Debian server, download the release installer and checksum manifest, verify the installer, then run the wizard:

```bash
curl -fsSLO https://github.com/dashbehrad/UPN-Core/releases/latest/download/install.sh
curl -fsSLO https://github.com/dashbehrad/UPN-Core/releases/latest/download/checksums.txt
sha256sum --ignore-missing -c checksums.txt
sudo bash install.sh
```

The wizard configures the server, applies firewall rules using the available supported backend (ufw, firewalld, or nftables) for the server's UDP port (default `3478`, alternates `8443` and `2053`), lets `upnd` generate its WebRTC identity and DTLS certificate under `/etc/upn/certs`, and prints the enrollment profile. Protect the printed profile while transferring it to clients.

### 2. Enroll a client and import its profile

Use the wizard or run:

```bash
sudo upn server add-client <name>
```

The command issues a `upn://v2/...` profile. Transfer it to the intended device using a trusted channel and import it in the Windows or Android app, or with `upn import <uri-or-file>` / `upnd -import-profile '<uri>'`. Old `upn://v1/...` profiles are no longer accepted: reissue a v2 profile from the server (see the [migration note](docs/MIGRATION_V1_TO_V2.md)).

## Clients

### Windows desktop

Run `UPN-Setup-x64.exe` from the [latest release](https://github.com/dashbehrad/UPN-Core/releases/latest). The installer provides the desktop app, `upn`, and `upnd`. The desktop settings are persisted. Minimize-to-tray and auto-reconnect are supported, and the app can manage the Windows system proxy. For `upn://v2` profiles the desktop uses **TUN mode** by default; if the TUN adapter cannot be activated (for example, Wintun is unavailable or the daemon lacks privileges), it falls back automatically to **System Proxy** mode and shows a "TUN fallback" note with the reason. The unimplemented kill switch, launch-at-startup, start-minimized, and desktop DNS editing options are not included.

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

The Android app connects through a WebRTC session over UDP and protects its tunnel sockets from being routed back into its own VPN. The app itself is not excluded from the VPN. The VPN interface is IPv4-only with MTU 1100 (no IPv6 address, route or `allowFamily(AF_INET6)`). Split-tunnel package selection uses exact package-name matches. After connecting, a self-test asks several independent HTTPS services for the observed egress IP (`ipwho.is`, `api.ipify.org`, `ipv4.api.ipv8.net/get-ip`, `ifconfig.me/ip`, `ipv4.icanhazip.com`, `checkip.amazonaws.com`), discards answers that are not public addresses (such as a carrier-hijacked DNS answer), retries with backoff, and reports the verified IP, or **“handshake only — data path not verified”** when no probe succeeded and no return traffic was seen.

Android profile DNS settings are applied through `VpnService`. The server's handshake advertises the tunnel gateway (`10.88.0.1`) as the DNS server and `upnd` answers DNS inside the tunnel, so name resolution does not depend on the carrier's resolver.

#### Installing the APK on Android

Download `UPN-Android-v1.0.apk` from the [latest release](https://github.com/dashbehrad/UPN-Core/releases/latest) on the phone (or copy it over), then:

1. **Open the downloaded file** from the notification or the Files app.
2. **Allow installs from that app.** Android blocks the first attempt from a browser or file manager with *“For your security, your phone is not allowed to install unknown apps from this source.”* Tap **Settings** on that prompt and turn on **Allow from this source** (the same switch lives under **Settings → Apps → Special app access → Install unknown apps**). Go back and tap the APK again.
3. **Pass the Play Protect prompt.** If Google Play Protect shows *“Unsafe app blocked”* or an unknown-app warning, tap **More details → Install anyway** (some builds offer **Scan app** first; either way the install continues from that screen).
4. **Upgrading an old install.** If a build signed with an earlier random key is installed, uninstall it first (export your profile), then install this APK and import the profile again. Builds signed with the current release key update in place and keep profiles.

**Why the “unknown source” prompt appears.** Android only trusts apps installed from Google Play by default. UPN is distributed directly from GitHub and signed with its own release key, so the phone cannot vouch for the developer through Play and asks you to confirm. It is the operating system's warning about sideloading, not a fault in the APK: the release APK is signed with the same key as earlier builds of this release, has a newer `versionCode` than the previous build, is not debuggable, targets API 34, and carries APK Signature Scheme v2 and v3 signatures. Newer Android versions and Play Protect sometimes show only **Install anyway** (without the **Scan app** shortcut) for a freshly built APK they have not seen before; no code inside the APK can remove this prompt, and the app cannot grant itself the install permission.

## Transport

UPN is WebRTC-only. The server listens on a single UDP port (`webrtc_port`, default `3478`; alternates `8443` and `2053` are supported by config, installer and profiles) and accepts WebRTC Direct-style sessions: the client synthesizes the server's SDP from the `upn://v2` profile (server IPv4 address, UDP port and DTLS certificate fingerprint), sends a STUN binding request whose ICE credentials are derived from the client's auth token, and the server creates the session on that first STUN request. No traffic is forwarded until the client authenticates on the control channel, bound to both DTLS fingerprints.

Inside the session, data travels over four kinds of data channels: `ctrl` (control and authentication), `tun` (unreliable, unordered IP packets for TUN mode), `dns` (DNS queries) and `s-N` streams (TCP streams used by the local SOCKS5/HTTP proxy and Android's stream path). The tunnel MTU is 1100–1150 bytes with MSS clamping; IPv6 on the tunnel interface is disabled (server firewall rules drop IPv6 tunnel traffic and Android has no IPv6 address or route).

There is no TCP, TLS or WebSocket listener in `upnd`, no hidden TCP fallback, and no DPI transport controls. An optional build tag (`covertdtls`, using `go.covert.mod`) enables covert-dtls ClientHello mimicry for the DTLS handshake; the default release binaries use standard DTLS and do not depend on it.

## Split tunneling

Split tunneling controls which applications use the tunnel where supported by the client. Android matches selected applications by exact package name; it does not use partial-name matching. Android DNS settings in a profile are applied by Android's `VpnService` only. Desktop DNS editing and Linux TUN routing are not supported.

## Server administration

The server wizard applies firewall rules (UDP only) through the available ufw, firewalld, or nftables backend. `server.json` needs only the WebRTC settings: `webrtc_port` (default 3478), optional `webrtc_alt_ports`, `public_endpoint`, and optionally `webrtc_dtls_cert_path`/`webrtc_dtls_key_path`. Legacy keys (`ws_port`, `tcp_tls_port`, `quic_port`, `relay_port`, `tls_cert_path`, `tls_key_path`) are ignored with a startup warning; no legacy TLS certificate or `server.pin` is generated anymore. The tunnel subnet is `10.88.0.0/24`. `/dev/net/tun` is managed as `0660 root:upn` through tmpfiles.d rather than made world-writable, and the systemd unit is hardened. `/etc/upn` and the files the wizard writes belong to `root:upn` (`0750` directories, `0640` files, `0770` for `/etc/upn/certs`) so the unprivileged `upn` service account can read its config and write its WebRTC identity, DTLS certificate and pin (`/etc/upn/certs/webrtc.pin`). `upnd` also answers DNS inside the tunnel on the tunnel gateway address (`10.88.0.1`), forwarding queries to the public resolvers in `dns_resolvers` (with `1.1.1.1` and `9.9.9.9` as fallbacks and DNS-over-HTTPS as a last resort), so clients do not depend on their carrier's DNS.

Common commands:

```bash
sudo upn server status
sudo upn server clients
sudo upn server add-client <name>
sudo upn server revoke-client <client_id>
sudo upn server uninstall
sudo upn server uninstall --purge
```

To rotate a client's credential/profile, enroll a replacement with `add-client`, securely deliver the new profile, confirm it works, then revoke the old client. Revocation takes effect on the next authentication; active sessions are torn down when the client record is revoked. Server identity rotation changes the Ed25519 identity and DTLS certificate clients trust and requires new `upn://v2` profiles to be distributed securely.

`upn server uninstall` removes the service, unit, binaries, sysctl/tmpfiles drop-ins, and UPN firewall rules. Add `--purge` to also remove `/etc/upn` and the `upn` system user. Back up configuration and client records before purging.

## Security model

The tunnel is a WebRTC peer connection (DTLS 1.2 over UDP) whose server certificate fingerprint (`sha-256:...`) is pinned in the `upn://v2` profile. The profile also carries the server's Ed25519 identity public key and is signed by it, so a client rejects a profile whose endpoints, fingerprint or credentials were altered. The client's ICE credentials are derived from its auth token; the server only creates a session for a valid, non-revoked client, and the client must authenticate on the `ctrl` channel (bound to both DTLS fingerprints) before any `tun`, `dns` or `s-N` traffic is forwarded.

The server keeps its WebRTC identity (Ed25519), DTLS certificate/key and pin under `/etc/upn/certs`; they are generated at first start only if absent and reused across restarts. The pin is not mutual key-based client authentication: client identity is the token carried inside the DTLS channel, so a compromised client or server is not protected by the pin alone. Forward secrecy comes from DTLS. Obtain profiles through a trusted channel: whoever holds a profile can connect as that client until it is revoked.

## Building from source

Prerequisites include Go 1.26+ (see `core/go/go.mod`), stable Rust (edition 2021), and for Android the Android SDK, NDK and Gradle toolchain plus `gomobile`.

```bash
# Go core
cd core/go
go test ./...
go build -o ../../bin/upnd ./cmd/upnd

# Optional covert-dtls variant (separate module file)
go build -tags covertdtls -modfile=go.covert.mod -o ../../bin/upnd-covert ./cmd/upnd

# Rust workspace (from repository root)
cargo build --release
cargo test --workspace

# Android: build the Go core into mobile.aar first, then the app
cd core/go
gomobile bind -target=android/arm64 -androidapi=26 -javapkg= -o ../../apps/android/app/libs/mobile.aar ./mobile
cd ../../apps/android
gradle testDebugUnitTest assembleDebug
```

The Linux distribution provides the CLI and core, not the GUI. Windows desktop functionality (including TUN mode) is built for Windows; do not infer a Linux GUI or TUN feature from the shared Rust workspace.

## Testing and CI

On every push and pull request, CI runs Go tests with the race detector, `go vet` and `gofmt` checks, builds and tests the covert-dtls tagged variant; Rust formatting, clippy and tests; Android unit tests and a debug build (after `gomobile bind`); and shell checks. These are automated checks, not substitutes for testing on physical Android devices, Windows hosts, and real networks.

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
- There is no TCP fallback: if UDP is blocked between client and server, the tunnel does not connect.
- Profile DNS settings are applied on Android only; desktop DNS editing is not available.
- Client authentication is token-based inside the DTLS session; mutual client key authentication is not implemented.
- Old `upn://v1/...` profiles are rejected and must be reissued as `upn://v2/...` from the server.
- Traffic shape is not hidden by padding; only the optional covert-dtls build changes the DTLS ClientHello.
- Android always asks for confirmation before installing an APK that did not come from Google Play; see [Installing the APK on Android](#installing-the-apk-on-android).

## Acknowledgements

Thanks to [Psiphon-Labs/covert-dtls](https://github.com/Psiphon-Labs/covert-dtls) for the optional DTLS ClientHello mimicry.

Thanks to [2dust/v2rayNG](https://github.com/2dust/v2rayNG) for Android VPN/tunnel settings design.

## License

Licensed under the [Apache-2.0](LICENSE) License.
