<p align="center">
  <img src="assets/upn-logo.png" alt="UPN Shield Logo" width="140" />
</p>

<h1 align="center">UPN-Core — Ultimate Private Network (v1.0.0)</h1>

**UPN-Core** (`v1.0.0`) is the core platform for **UPN (Ultimate Private Network)** — a modular private network and encrypted tunneling system featuring a Go core daemon (`upnd`), Rust desktop and terminal applications (`iced` GUI and `ratatui` TUI/CLI), and authenticated local IPC and configuration protocols.

## Features

- **Go Core Daemon (`upnd`)**: Manages network transport (`quic`, `tcp_tls`, `ws_tls`, `relay`), tunneling (`system_proxy` and `tun` modes), DNS configuration, encrypted profile storage, and real-time metrics/diagnostics.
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
│   └── terminal/            # CLI & TUI (clap + ratatui) + server management wizard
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

**One-click install / update** (installs or updates native `upnd`/`upn` binaries and the `systemd` service, then launches the 3-step interactive setup wizard):

```bash
curl -fsSL "https://raw.githubusercontent.com/dashbehrad/UPN-Core/main/server/installer/install.sh?$(date +%s)" | sudo bash
```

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

## Acknowledgements

Thanks to [github.com/DrAlanK/Alan-RIP-Dpi-Windows](https://github.com/DrAlanK/Alan-RIP-Dpi-Windows).

## License

Licensed under the [Apache-2.0](LICENSE) License.
