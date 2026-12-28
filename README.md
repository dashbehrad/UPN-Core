<p align="center">
  <img src="assets/upn-logo.png" alt="UPN Shield Logo" width="140" />
</p>

<h1 align="center">UPN-Core — Ultimate Private Network (v1.0.0)</h1>

**UPN-Core** (`v1.0.0`) is the core platform for **UPN (Ultimate Private Network)** — a modular private network and encrypted tunneling system featuring a Go core daemon (`upnd`), Rust desktop and terminal applications (`iced` GUI and `ratatui` TUI/CLI), and authenticated local IPC and configuration protocols.

## Features

- **Go Core Daemon (`upnd`)**: Manages network transport (`quic`, `tcp_tls`, `ws_tls`, `relay`), TCP and WebSocket tunnel transports selectable from the desktop and Android clients, tunneling (`system_proxy` and `tun` modes), DNS configuration, encrypted profile storage, and real-time metrics/diagnostics.
- **DPI evasion (OOB injection + vectors)**: The desktop/CLI core relay and the Android VPN tunnel split the first TLS ClientHello at SNI-aware boundaries and inject TCP urgent (`MSG_OOB` / `sendUrgentData`) bytes so SNI-based DPI desynchronises while the server receives a valid stream — the OOB technique popularised by [Alan-RIP-Dpi-Windows](https://github.com/DrAlanK/Alan-RIP-Dpi-Windows). Selectable vectors (auto, off, sni-oob, sni-tag-oob, cipher-oob, double-oob, triple-records, fibonacci-records, micro-fragments, preamble-burst) are configurable from the desktop and Android settings; `auto` reframes the ClientHello into multiple TLS records with alternating record versions, injects OOB bytes and paces the early uplink. The core also tunes tunnel sockets (buffers, MSS clamp, pacing), keeps a warm pre-connected socket pool, and adds path-MTU + egress-IP diagnostics.
- **Desktop GUI (`apps/desktop`)**: Cross-platform desktop client built in Rust with `iced` (English default).
- **CLI & TUI (`apps/terminal`)**: Full-featured command-line interface and interactive terminal UI (`ratatui`) for client connections, diagnostics, and Ubuntu/Debian server administration.
- **Encrypted Configuration Protocol (`upn://v1/`)**: Password-protected configuration envelopes using **Argon2id** key derivation, **XChaCha20-Poly1305** AEAD encryption with bound AAD, and deterministic **SHA-256** canonical payload fingerprints.
- **Authenticated Local IPC (`v1`)**: Newline-delimited JSON (NDJSON) over Unix Domain Sockets (`/run/upn/upnd.sock` or `$XDG_RUNTIME_DIR/upn/upnd.sock`) on Linux and Named Pipes (`\\.\pipe\upn-core-v1`) on Windows, protected by a 256-bit bearer token (`upn-ipc.token`).

## Repository Structure

```text
UPN-Core/
├── assets/                  # Application logo (upn-logo.png)
├── core/go/                 # Go core daemon (upnd), controller, transport, tunnel, DNS, IPC
├── apps/
│   ├── shared/              # Shared Rust crate (config, crypto, IPC client, localization, models)
│   ├── desktop/             # Desktop GUI client (iced)
│   ├── terminal/            # CLI & TUI (clap + ratatui) + server management wizard
│   └── android/             # Android VPN client (Java, VpnService + UPN2 raw IPv4 tunnel)
├── protocol/
│   ├── configuration/v1.md  # upn://v1/ encrypted URI & canonical JSON specification
│   └── ipc/v1.md            # Local IPC v1 transport, auth, and operations specification
├── server/
│   ├── installer/install.sh # Ubuntu/Debian one-click installer script
│   └── service/             # systemd unit file (upn-server.service)
└── packaging/
    ├── debian/              # Debian packaging metadata (control, postinst)
    └── windows/             # Windows Inno Setup script (upn.iss)
```

## Prerequisites

- **Go** 1.23+
- **Rust** toolchain (`cargo`, edition 2021)
- **Linux Server (optional)**: Ubuntu or Debian with `systemd` and `/dev/net/tun`

## Building from Source

### 1. Build & Test the Go Core Daemon (`upnd`)

```bash
cd core/go
go test ./...
go build -o ../../bin/upnd ./cmd/upnd
```

### 2. Build the Rust Workspace (CLI/TUI & Desktop)

```bash
cargo build --release
```

## Usage

### Start the Core Daemon

```bash
./bin/upnd
```

### Client CLI & TUI (`upn`)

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

### Server Administration (Ubuntu / Debian)

**Verified install / update** (installs or updates native `upnd`/`upn` binaries and the `systemd` service, then launches the 3-step interactive setup wizard). Download the release installer and its checksum manifest, verify the installer, then run it:

```bash
curl -fsSLO https://github.com/dashbehrad/UPN-Core/releases/latest/download/install.sh
curl -fsSLO https://github.com/dashbehrad/UPN-Core/releases/latest/download/checksums.txt
sha256sum --ignore-missing -c checksums.txt
sudo bash install.sh
```

The installer downloads the release binaries and service unit, verifies every file against `checksums.txt` before touching the system, and rolls back UPN-owned files if installation fails. Piped execution (`curl ... | sudo bash`) is refused.

Or run the installer manually from a local clone:

```bash
sudo bash server/installer/install.sh
```

**Clean uninstall / reinstall**:

```bash
sudo systemctl disable --now upn-server 2>/dev/null || true
sudo rm -rf /usr/local/bin/upn /usr/local/bin/upnd /etc/upn /etc/systemd/system/upn-server.service
sudo systemctl daemon-reload
```

Additional server commands:

```bash
upn server status
upn server clients
upn server add-client <name>
upn server revoke-client <client_id>
upn server uninstall
```

## Android App (`apps/android`)

The Android client (`network.upn.android`, version **1.0.0**) creates a real system VPN
with Android's `VpnService` and tunnels all device IPv4 traffic to your UPN server over
the **UPN2** raw-IPv4-over-TCP protocol.

### Requirements

- Android 8.0+ (API 26+)
- UPN server running `upnd` **v1.0.0 or newer** (UPN2 tunnel mode). Update the server
  binary from the latest release, then `sudo systemctl restart upn-server`. The server
  creates an `upn-srv0` TUN device, enables IPv4 forwarding, and configures NAT
  (`iptables` or `nftables`) for the server subnet (`10.88.0.0/24`).
- The prebuilt APK is attached to the `v1.0.0` GitHub release as `UPN-Android-v1.0.0.apk`.

### Setup

1. Install `UPN-Android-v1.0.0.apk` on the device (allow install from unknown sources).
2. Open UPN, go to **Configurations**, paste your `upn://v1/...` configuration URI and
   the export password you set during `upn server install`, then tap **Import profile**.
   Alternatively add a profile manually with the server endpoint, Peer ID, and Client ID.
3. Return to **Home** and tap **Connect**, then accept Android's VPN request.
4. The Home screen shows the VPN IP assigned by the server, the server's public exit IP,
   throughput, ping, and session duration.

### Build from source

```bash
cd apps/android
gradle assembleDebug        # debug APK
gradle assembleRelease      # release APK (set UPN_KEYSTORE_PATH, UPN_KEYSTORE_PASSWORD,
                            # UPN_KEY_ALIAS, UPN_KEY_PASSWORD to sign it)
```

The release workflow builds and signs the APK automatically on tags.

## Acknowledgements

Thanks to [github.com/DrAlanK/Alan-RIP-Dpi-Windows](https://github.com/DrAlanK/Alan-RIP-Dpi-Windows).

## License

Licensed under the [Apache-2.0](LICENSE) License.
