# UPN — Ultimate Private Network

UPN is a private tunnel for connecting your devices to an exit server that you operate. It combines a self-hosted server with Windows, command-line, and Android clients.

> **Status:** Version 1.0.0 behavior. This README describes the pinned-TLS release, not earlier builds that still used plaintext tunnel transport. See the [change summary](docs/CHANGELOG.md) for what changed.

## What UPN is

Run the UPN server on your VPS, enroll clients, and import the issued profile on each device. Tunnel traffic travels through TLS after the client verifies the server's public-key pin. Desktop and CLI clients expose a local SOCKS5/HTTP proxy; Android can route traffic through its VPN service.

UPN is self-hosted software, not a managed VPN service. You provide and administer the server.

## Components

- **Go core (`upnd`)** — server listeners, TLS transport, tunnel handling, local client proxy, and IPC.
- **Rust CLI/TUI (`upn`)** — profile and connection commands, plus server administration and setup wizard.
- **Windows desktop app** — graphical client; can use the Windows system proxy.
- **Android app** — `VpnService` tunnel with per-app routing and profile DNS settings.
- **Linux CLI/core** — CLI/TUI and local proxy only. Linux releases do not include the GUI, and Linux has no TUN mode or system-proxy integration.

## Security model

Each server keeps one TLS key pair under `/etc/upn/certs`. It is generated at first start only if absent, and reused across restarts. The server writes a pin to `/etc/upn/certs/server.pin`: base64-encoded SHA-256 of the certificate's DER SubjectPublicKeyInfo (SPKI). Issued profiles include the optional `server_pin` field; for this release, clients require it and fail closed if it is absent or does not match.

Both supported transports use TLS. The server rejects plaintext tunnel connections; it does not provide unauthenticated TLS or accept legacy client records without `auth_token_sha256`. The client's bearer auth token is sent only inside the TLS channel, after pin verification. The pin lets the client detect a server presenting a different key; TLS protects the connection against passive observation and in-transit modification when that key matches.

A pin is not mutual key-based client authentication and does not protect a compromised client or server. There is no client public-key authentication yet; client identity uses a token inside pinned TLS. Forward secrecy depends on the TLS implementation and configuration, not on the pin itself. Pin distribution and rotation require care: the pin arrives with the profile, so obtain the profile through a trusted channel. Old profiles without a pin must be re-issued with `upn server add-client` or the server wizard. See [Security Model](docs/SECURITY_MODEL.md) for details.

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

The Windows installer provides the desktop app, `upn`, and `upnd`. The desktop settings are persisted. Minimize-to-tray and auto-reconnect are supported, and the app can manage the Windows system proxy. The unimplemented kill switch, launch-at-startup, start-minimized, and desktop DNS editing options are not included.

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

Android profile DNS settings are applied through `VpnService`. The server's handshake advertises the tunnel gateway (`10.88.0.1`) as the DNS server and `upnd` answers DNS inside the tunnel, so name resolution does not depend on the carrier's resolver. See the release signing note below before upgrading an APK signed by an earlier random-key build.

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

## Acknowledgements

Thanks to [DrAlanK/Alan-RIP-Dpi-Windows](https://github.com/DrAlanK/Alan-RIP-Dpi-Windows) for DPI-evasion research and techniques.

Thanks to [2dust/v2rayNG](https://github.com/2dust/v2rayNG) for Android VPN/tunnel settings design.

## License

Licensed under the [Apache-2.0](LICENSE) License.
