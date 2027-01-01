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

> **Version 2.0 — Desync mode.** Alongside the WebRTC tunnel (`upn://v2/...` profiles, DTLS over a single UDP port) UPN 2.0 adds a third connection mode, **Desync**: a spoofdpi-style DPI bypass that sends the first TLS ClientHello of each connection in segments, out of order, or behind a low-TTL decoy so the SNI is not filtered, then carries the connection directly over a user-space TUN stack. Desync is the default connection mode on Windows and Android (the existing WebRTC TUN and System Proxy modes stay available). The earlier TLS/WebSocket transports, the DPI transport controls and the `upn://v1` profile format were removed in 1.0; see the [migration note](docs/MIGRATION_V1_TO_V2.md) and the [change summary](docs/CHANGELOG.md).

## Contents

- [What UPN is](#what-upn-is)
- [Components](#components)
- [Quick start](#quick-start)
- [Clients](#clients) — including [installing the APK on Android](#installing-the-apk-on-android)
- [Transport](#transport) — including [Desync mode](#desync-mode-dpi-bypass)
- [Endpoint memory](#endpoint-memory)
- [Split tunneling](#split-tunneling)
- [Server administration](#server-administration)
- [Security model](#security-model)
- [Building from source](#building-from-source)
- [Testing and CI](#testing-and-ci)
- [Android release signing and upgrade note](#android-release-signing-and-upgrade-note)
- [Limitations](#limitations)
- [Acknowledgements](#acknowledgements)
- [Attribution](#attribution)
- [License](#license)

## What UPN is

Run the UPN server on your VPS, enroll clients, and import the issued `upn://v2/...` profile on each device. The client opens a WebRTC session to the server's UDP port: the server's DTLS certificate fingerprint is pinned by the profile, and the session is authenticated inside the encrypted channel before any traffic is forwarded. On Windows and Android the default connection mode is **Desync**, which bypasses DPI filtering of the TLS ClientHello and needs no server profile (see [Desync mode](#desync-mode-dpi-bypass)); the WebRTC tunnel stays available as TUN mode (falling back to the system proxy on Windows if the TUN adapter cannot be activated), Linux and the CLI expose a local SOCKS5/HTTP proxy, and Android routes WebRTC traffic through its `VpnService`.

UPN is self-hosted software, not a managed VPN service. You provide and administer the server.

## Components

| Component | What it does |
| --- | --- |
| **Go core (`upnd`)** | Server UDP/WebRTC listener, tunnel handling (TUN, DNS, TCP streams), local client proxy, Windows TUN adapter, Android bridge, the Desync DPI-bypass engine (`internal/desync`, `internal/desynctun`), and IPC. |
| **Rust CLI/TUI (`upn`)** | Profile and connection commands, plus server administration and setup wizard. |
| **Windows desktop app** | Graphical client; Desync mode by default, WebRTC TUN for `upn://v2` profiles (with automatic fallback to System Proxy). Settings has a Desync card (strategy, split point, fake SNI, TTL, DNS, Test, Save). |
| **Android app** | Desync mode by default (no root, `VpnService` TUN fed to the Go core's Desync stack, outbound sockets protected with `VpnService.protect`), plus the WebRTC `VpnService` tunnel (IPv4-only interface, MTU 1100–1500, default 1280), per-app routing and profile DNS settings. Adaptive launcher icon (dark `#0B0F17` background with a smaller white UPN shield logo inside the safe zone). Bypass LAN is off by default. |
| **Linux CLI/core** | CLI/TUI, local SOCKS5/HTTP proxy and the Linux TUN implementation in the core (catch-all `/1` routes, IPv6 black-hole, system resolver). Linux releases do not include the GUI and have no system-proxy integration: when TUN mode cannot start, the controller keeps the local proxy and reports `system_proxy_unsupported` in `fallback_reason`. |

## Quick start

### 1. Install and configure the server

On a supported Ubuntu/Debian server, download the release installer and checksum manifest, verify the installer, then run the wizard:

```bash
curl -fsSLO https://github.com/dashbehrad/UPN-Core/releases/latest/download/install.sh
curl -fsSLO https://github.com/dashbehrad/UPN-Core/releases/latest/download/checksums.txt
sha256sum --ignore-missing -c checksums.txt
sudo bash install.sh
```

The wizard configures the server, applies firewall rules using the available supported backend (ufw, firewalld, or nftables) for the server's UDP port (default `443`, alternates `8443` and `2053`), lets `upnd` generate its WebRTC identity and DTLS certificate under `/etc/upn/certs`, and prints the enrollment profile. Protect the printed profile while transferring it to clients.

The installer also raises the kernel UDP socket buffer limits that the WebRTC sockets use: it writes `/etc/sysctl.d/99-upn.conf` with `net.core.rmem_max=4194304` and `net.core.wmem_max=4194304` (4 MiB, matching the core's `SetReadBuffer` 4 MiB / `SetWriteBuffer` 1 MiB in `core/go/internal/webrtc/settings.go`) and applies it with `sysctl -p`. This is idempotent and runs on every install and update. Where `/etc/sysctl.d` is absent, or `sysctl` cannot write `/proc/sys` (containers, read-only `/proc/sys`), the installer prints a warning and continues; `upnd` still runs with the kernel's default buffer limits.

The installer verifies the release checksums and fails closed if `checksums.txt` cannot be downloaded; when the release publishes a signed manifest (`checksums.txt.sig`), set `UPN_RELEASE_GPG_KEY` to the URL or path of the release public key so `install.sh` verifies the signature. The installer never builds a branch: if the prebuilt binary is unavailable, a source build requires `UPN_ALLOW_SOURCE_BUILD=1` and a pinned `UPN_SOURCE_REF` (a release tag such as `v2.0`, or a full 40-hex commit), and the installed Go toolchain must satisfy `go.mod`.

### 2. Enroll a client and import its profile

Use the wizard or run:

```bash
sudo upn server add-client <name>
```

The command issues a `upn://v2/...` profile. Transfer it to the intended device using a trusted channel and import it in the Windows or Android app, or with `upn import <uri-or-file>` / `upnd -import-profile '<uri>'`. Old `upn://v1/...` profiles are no longer accepted: reissue a v2 profile from the server (see the [migration note](docs/MIGRATION_V1_TO_V2.md)).

## Clients

### Windows desktop

Run `UPN-Setup-x64.exe` from the [latest release](https://github.com/dashbehrad/UPN-Core/releases/latest). The installer provides the desktop app, `upn`, and `upnd`. The desktop app requests administrator rights when it starts (`requireAdministrator` in its manifest, so Windows shows the UAC prompt on every launch); TUN mode needs that elevation to create the Wintun adapter and add its firewall rules. The desktop settings are persisted. Minimize-to-tray and auto-reconnect are supported, and the app can manage the Windows system proxy. The **Desync** mode is the default connection mode (Windows); its settings live in the Desync card in Settings (strategy Auto/Split/Disorder/Fake/Off, split point, fake SNI, TTL, DNS, a **Test** button that runs a real TLS handshake through the selected strategy and a **Save** button). Choosing **TUN** for a `upn://v2` profile uses **TUN mode** over WebRTC; if the TUN adapter cannot be activated (for example, Wintun is unavailable or the daemon lacks privileges), it falls back automatically to **System Proxy** mode and shows a "TUN fallback" note with the reason. The unimplemented kill switch, launch-at-startup, start-minimized, and desktop DNS editing options are not included. If `upnd` is started without administrator rights it asks for elevation through UAC (an elevated instance takes over from the unelevated one automatically, and selecting TUN mode again re-asks for elevation); declining keeps the daemon running for System Proxy mode. The UPN adapter is a Wintun Ethernet-type adapter, so it appears under Network Connections (`ncpa.cpl`) and `Get-NetAdapter -Name UPN`, not in the Wi-Fi list; every activation step is logged to `%LOCALAPPDATA%\UPN\upnd.log` together with the failing command and a hint, and the same reason is shown on the Home screen when the client falls back to System Proxy. The **Ping** button on Home sends a real ping through the active tunnel (three ping/pong probes on the control channel) and shows the round-trip time or the reason it failed. In TUN mode an outbound IPv6 firewall rule and an NRPT rule (all DNS names) pin traffic and DNS to the tunnel while it is active, and both are removed on disconnect; in System Proxy mode the PAC URL (`AutoConfigURL`) is cleared while the proxy is set and restored afterwards. There is no firewall kill switch: `kill_switch` in the status is always `false`.

### CLI/TUI on Windows and Linux

Run `upn` without arguments for the terminal UI, or use commands such as:

```bash
upn status
upn connect
upn disconnect
upn profiles
upn import <uri-or-file>
upn diagnose
upn endpoints
upn endpoint-lock 8443
```

On Linux, `upn` and `upnd` provide a local SOCKS5/HTTP proxy bound to `127.0.0.1`. TUN mode is the core default when the profile is `upn://v2`: with root or `CAP_NET_ADMIN` and `/dev/net/tun` the core installs catch-all `0.0.0.0/1` and `128.0.0.0/1` routes (never replacing the default route), black-holes IPv6 with unreachable `::/1` and `8000::/1` routes, and points the system resolver at the tunnel DNS server (`resolvectl`, or `/etc/resolv.conf` with a backup); everything is restored on disconnect. Without those privileges TUN activation fails, and because Linux has no system-proxy backend the controller keeps the local proxy and records `system_proxy_unsupported: local proxy only at <addr>` in `fallback_reason`. To print proxy environment exports for the current shell, run:

```bash
upn connect --proxy-env
```

Linux releases ship the CLI (`upn`) and core (`upnd`), not the GUI.

### Android

**Desync is the default connection mode** on a fresh install (the choice is remembered once the user picks one). In Desync mode the app starts its `VpnService` interface (IPv4-only, address `198.18.0.1`, MTU 1100–1500 default 1280, DNS from the Desync settings, default `1.1.1.1`) and hands every packet to the Go core's Desync stack (`mobile.ConnectDesync`); the stack's outbound TCP and UDP sockets are protected with `VpnService.protect`, so they leave the phone outside the VPN interface. The **Desync** card in settings has the enable switch, strategy (Auto / Split / Disorder / Fake / Off), split point (SNI / Random / Chunk / First byte / None), fake SNI, TTL, DNS, **Save** and **Test** (a real TLS handshake; disabled while the VPN is connected because the test socket is not protected). No profile is needed for Desync; **Ping** is a WebRTC TUN feature. The WebRTC mode connects through a WebRTC session over UDP and protects its tunnel sockets from being routed back into its own VPN. The app itself is not excluded from the VPN. The VPN interface is IPv4-only with MTU 1100–1500 (default 1280, the server's profile MTU; an override in the app's settings accepts 1100–1500) and no IPv6 address, route or `allowFamily(AF_INET6)`. Split-tunnel package selection uses exact package-name matches. After connecting, a self-test asks `https://api.ip.sb/geoip` (JSON response, the `ip` field) which egress IP the tunnel presents, discards answers that are not public addresses (such as a carrier-hijacked DNS answer or a hostname that resolves to one), retries with backoff, and reports the verified IP, or **“handshake only — data path not verified”** when no probe succeeded and no return traffic was seen. There is no firewall kill switch: if the 10 s no-traffic guard fires, the app keeps the VPN interface up, marks the data path failed and shows "UPN: no traffic from the server"; on fatal errors it points to Android's own "Block connections without VPN" setting. Disconnecting or reconnecting during a slow dial cancels the pending dial instead of letting it tear down the next attempt.

**Bypass LAN is off by default.** With the default setting every IPv4 destination, local-network ranges included, goes through the VPN; turn on **Bypass LAN** in the app's settings to route only public IPv4 ranges through the VPN and keep the local network direct, like v2rayNG.

Android profile DNS settings are applied through `VpnService`. The server's handshake advertises the tunnel gateway (`10.88.0.1`) as the DNS server and `upnd` answers DNS inside the tunnel, so name resolution does not depend on the carrier's resolver. The app's own built-in fallback resolver (used only when the profile and the server provide no DNS server) is Quad9 (`9.9.9.9`), which is also the server's default upstream resolver. DNS over TCP port 53 to the gateway is served the same way (the server listens on TCP 53 on the gateway address inside the tunnel and accepts it only on the tunnel interface); without that listener TCP 53 is dropped so it cannot leak to the host.

The app's interface uses the [Liquid-Glass-Android](https://github.com/QWEA0/Liquid-Glass-Android) library (MIT, `com.github.QWEA0:liquidglass` from JitPack): the Connect control is a glass toggle, cards and inputs are glass panels over an aurora backdrop, and the tab bar is a glass droplet that can be pressed and dragged across the tabs and springs to the nearest tab on release. **Ping** runs a real ping inside the connected tunnel (`Session.Ping` in the Go core) and shows the round-trip time or the reason it failed.

#### Installing the APK on Android

Download `UPN-Android-v2.0.apk` from the [latest release](https://github.com/dashbehrad/UPN-Core/releases/latest) on the phone (or copy it over), then:

1. **Open the downloaded file** from the notification or the Files app.
2. **Allow installs from that app.** Android blocks the first attempt from a browser or file manager with *“For your security, your phone is not allowed to install unknown apps from this source.”* Tap **Settings** on that prompt and turn on **Allow from this source** (the same switch lives under **Settings → Apps → Special app access → Install unknown apps**). Go back and tap the APK again.
3. **Pass the Play Protect prompt.** If Google Play Protect shows *“Unsafe app blocked”* or an unknown-app warning, tap **More details → Install anyway** (some builds offer **Scan app** first; either way the install continues from that screen).
4. **Upgrading an old install.** If a build signed with an earlier random key is installed, uninstall it first (export your profile), then install this APK and import the profile again. Builds signed with the current release key update in place and keep profiles.

**Why the “unknown source” prompt appears.** Android only trusts apps installed from Google Play by default. UPN is distributed directly from GitHub and signed with its own release key, so the phone cannot vouch for the developer through Play and asks you to confirm. It is the operating system's warning about sideloading, not a fault in the APK: the release APK is signed with the same key as earlier builds of this release, has a newer `versionCode` than the previous build, is not debuggable, targets API 34, and carries APK Signature Scheme v2 and v3 signatures. Newer Android versions and Play Protect sometimes show only **Install anyway** (without the **Scan app** shortcut) for a freshly built APK they have not seen before; no code inside the APK can remove this prompt, and the app cannot grant itself the install permission.

## Transport

UPN is WebRTC-only. The server listens on a single UDP port (`webrtc_port`, default `443`; alternates `8443` and `2053` are supported by config, installer and profiles) and accepts WebRTC Direct-style sessions: the client synthesizes the server's SDP from the `upn://v2` profile (server IPv4 address, UDP port and DTLS certificate fingerprint), sends a STUN binding request whose ICE credentials are derived from the client's auth token, and the server creates the session on that first STUN request. No traffic is forwarded until the client authenticates on the control channel, bound to both DTLS fingerprints. The server verifies the STUN request's `MESSAGE-INTEGRITY` against the token-derived password before it creates a session object, and each client can hold at most 4 live sessions on the server (the oldest is evicted beyond that); revoking a client closes its live sessions.

Inside the session, data travels over four kinds of data channels: `ctrl` (control and authentication), `tun` (unreliable, unordered IP packets for TUN mode), `dns` (DNS queries) and `s-N` streams (TCP streams used by the local SOCKS5/HTTP proxy and Android's stream path). The tunnel MTU is 1100–1500 bytes (default 1280, the IPv6 minimum link MTU) with MSS clamping at MTU − 40 (1240 at 1280, 1460 at 1500); IPv6 on the tunnel interface is disabled (the server writes `disable_ipv6=1` on the tunnel interface before bringing it up and its firewall rules drop IPv6 tunnel traffic; Android has no IPv6 address or route). A full-size 1280-byte packet is split into two SCTP chunks by pion's fixed 1191-byte SCTP outbound MTU.

There is no TCP, TLS or WebSocket listener in `upnd` and no hidden TCP fallback; the only transport-shaping control is the ClientHello profile. The client's first DTLS flight is a captured browser DTLS 1.2 ClientHello: the mimicry code is vendored in `core/go/internal/dtlsmimic` (adapted from Psiphon-Labs/covert-dtls, MIT) and compiled into every build. The **ClientHello profile** setting picks which browser family the hello pretends to be: `auto` (default, a random captured Chrome or Firefox hello on every connect), `chrome`, `firefox`, or `off` (pion's plain hello). Only the client's first flight changes; the certificate, key exchange, fingerprint pinning and AUTH are pion's and the server side is unchanged. On Android the profile is in the Tunnel Defaults card, on desktop in Settings, and on the CLI with `upn clienthello [auto|chrome|firefox|off]`. The stored profile is kept in `endpoint-memory.json` next to the endpoint lock; `UPN_DTLS_CLIENTHELLO` sets it for a process with no stored setting and the legacy `UPN_WEBRTC_DTLS_MIMICRY=0` forces it off.

### Desync mode (DPI bypass)

Desync is a separate connection mode (no WebRTC session and no server profile) for networks that filter TLS by reading the SNI in the ClientHello. The Go core implements it in `internal/desync` (ClientHello parser/builder, segmentation, fake prefix, dialer) and `internal/desynctun` (a gVisor user-space TCP/IP stack between the TUN device and the dialer):

- **Strategies.** `auto` (default; on Windows it resolves to `disorder` until the fake path is validated there), `split` (the ClientHello is sent in several TCP segments so the SNI falls across a segment boundary; split points `sni` default, `random`, `chunk:N`, `first-byte`, `none`), `disorder` (segments are sent out of order with a one-TTL first segment, the standard spoofdpi trick), `fake` (a decoy ClientHello with a low TTL and a harmless fake SNI is sent first, then the real bytes are retransmitted over the same sequence numbers; on Linux and Android the fake payload is sent zero-copy with `vmsplice`/`splice`, on Windows with `TransmitFile`), and `off`.
- **What it does not touch.** Only the first TLS ClientHello of each TCP connection is shaped. Non-TLS traffic passes through unchanged. QUIC (UDP/443 with a long header) is dropped silently so browsers fall back to TCP/TLS, which Desync can shape; other UDP flows are relayed with a 60 s idle timeout.
- **Settings.** `mode`, `split_mode`, `fake_sni` (default `www.google.com`), `ttl` (default 3, the decoy must expire before the server) and `dns` (default `1.1.1.1`, Cloudflare; set `8.8.8.8` or another IPv4 resolver if Cloudflare is unreachable on your network). They are stored in `endpoint-memory.json` and exposed over IPC as `get_desync` / `set_desync`, with `test_desync` running a real TLS handshake through the configured strategy: a hostname is resolved with the configured DNS server first, then the handshake uses the hostname as SNI. On the desktop and Android the **Test** button uses it; on the CLI `upn` shows the settings and `M` cycles System Proxy → TUN → Desync in the terminal UI.
- **Routing.** On Windows the TUN adapter is IPv4-only with IPv6 blocked as in TUN mode; on Android the Desync `VpnService` interface carries IPv4 (`198.18.0.1`) and captures IPv6 into a black-hole sink address (`fd00:7570:6e::2`, route `::/0`, or `2000::/3` with Bypass LAN) whose packets the TUN reader drops, so IPv6 on mobile networks cannot bypass Desync. Outbound sockets of the Desync stack bypass the TUN interface (`SO_BINDTODEVICE`/`IP_UNICAST_IF` on desktop, `VpnService.protect` on Android).
- **DNS.** Queries go to the configured resolver directly (outside the tunnel) so they are not shaped by Desync; DNS-over-HTTPS is not part of 2.0. If the carrier hijacks or filters plain DNS, set another IPv4 resolver in the Desync settings (`8.8.8.8`, `1.1.1.1`).
- **Limits.** Desync is TCP/TLS shaping only (it does not defeat full SNI-based blocking by an on-path device that reassembles segments, nor ECH-only setups); it is not a replacement for the WebRTC tunnel's encryption or server-side egress policy. The fake strategy on Windows and the Android TUN path compile and pass unit tests, and are validated on real devices separately.

## Endpoint memory

Port `443` can be blocked on some networks while the alternate ports (`8443`, `2053`) work, or the other way round. UPN therefore remembers, **per network**, which of the profile's server endpoints works and how fast it was. The memory is kept by the Go core, so the Windows desktop client, the Linux CLI/core and the Android app (through the gomobile bindings) all share the same logic.

- **What is recorded.** For each endpoint of the profile (address:port) on the current network: attempts, successes, failures, a success rate, an exponential moving average of the connect latency (EMA, weight 0.30 on the newest sample) and the time of the last success.
- **Ordering.** On the next connect the endpoint that succeeded on this network is tried first, then the others by success rate and EMA. An endpoint that keeps failing is put in a cooldown (15 s after one failure, doubling with each consecutive failure up to 2 min) and moved behind the healthy ones, but it is never removed from the profile. An endpoint with no history keeps the profile's order.
- **Adaptive racing.** The transport no longer waits a fixed time before trying the next endpoint: the stagger before the next endpoint joins the race is twice the EMA latency of the endpoint being waited for, bounded to 0.7–2.5 s (2 s when nothing is known), and the per-attempt timeout is shortened to 4× that EMA latency but never below 6 s. A slow but working endpoint is given more time on a slow network, and a fast one is replaced quickly when it stops answering.
- **Autopilot fallback.** If an endpoint connects but the in-tunnel data-plane probe gets no answer, that endpoint is recorded as a failure for this network and the client moves on to the next endpoint in the same connect (instead of failing the whole connection). The attempt that finally passes the probe is recorded as a success and becomes the first choice next time.
- **Network identity.** The memory is bucketed by the active network: interface name and default gateway (`wlan0:192.168.1.1`), or the interface with the local IPv4 subnet when there is no gateway (Android mobile data). `UPN_NETWORK_KEY` overrides the key (useful for scripts and tests); `default` is used when nothing can be derived. Moving between Wi-Fi and mobile data on Android re-dials into the bucket of the new network.
- **Where it is stored.** Linux/macOS: `$XDG_CONFIG_HOME/upn/endpoint-memory.json` or `~/.config/upn/endpoint-memory.json` (`/etc/upn/endpoint-memory.json` when running as root); Windows: `%LOCALAPPDATA%\UPN\endpoint-memory.json`; Android: `endpoint-memory.json` in the app's private files directory. `UPN_NETMEMORY_PATH` overrides the path and `UPN_NETMEMORY=0` turns the memory off (pure profile order, fixed timings). Writes are atomic and a corrupt or unreadable file is treated as empty; learning failures never fail a connection.
- **Manual lock (strict override).** `upn endpoint-lock 8443` (or `203.0.113.5:8443`, or `auto`/`none` to clear) forces one endpoint: only the matching endpoint of the profile is tried, the learned order is ignored while the lock is set, and there is no silent fallback to another endpoint. A lock that matches none of the profile's endpoints is ignored (the client falls back to automatic ordering and says so in the log), so a stale lock cannot lock a user out. On Android the same setting is the **Endpoint lock** field in the app's settings (`TunnelPrefs`), with the same syntax and the same "empty or auto = learned" rule. The lock can also be set at start-up with `UPN_ENDPOINT_LOCK`.
- **Inspecting it.** `upn endpoints` prints the learned table for the current network (`candidate`, `ok`, `fail`, `success_rate`, `ema_ms`, `cooling`, `cooldown_ms`, `last_ok`, `order`) and the lock state. The same snapshot is the `endpoint_memory` block of IPC `get_stats` (and of the Android `Stats()` payload), and can be read or changed with the IPC operations `get_endpoint_memory` and `set_endpoint_lock`.

The in-tunnel DNS proxy also treats answers that point at known DNS-filter block addresses (`10.10.34.0/24`, `0.0.0.0/8`, `127.0.0.0/8`, `198.18.0.0/15`, `::`, `::1`, IPv4-mapped forms) as poisoned: the reply is not forwarded, the same upstream is asked again over TCP (a filtered UDP answer is often only injected on UDP), and if that is poisoned too the next upstream is tried; a poisoned DNS-over-HTTPS answer is rejected the same way.

## Split tunneling

Split tunneling controls which applications use the tunnel where supported by the client. Android matches selected applications by exact package name; it does not use partial-name matching. Android DNS settings in a profile are applied by Android's `VpnService` only. Desktop DNS editing and Linux TUN routing are not supported.

## Server administration

The server wizard applies firewall rules (UDP only) through the available ufw, firewalld, or nftables backend. `server.json` needs only the WebRTC settings: `webrtc_port` (default 443), optional `webrtc_alt_ports`, `public_endpoint`, and optionally `webrtc_dtls_cert_path`/`webrtc_dtls_key_path`. Legacy keys (`ws_port`, `tcp_tls_port`, `quic_port`, `relay_port`, `tls_cert_path`, `tls_key_path`) are ignored with a startup warning; no legacy TLS certificate or `server.pin` is generated anymore. The tunnel subnet is `10.88.0.0/24`. `/dev/net/tun` is managed as `0660 root:upn` through tmpfiles.d rather than made world-writable, and the systemd unit is hardened. `/etc/upn` and the files the wizard writes belong to `root:upn` (`0750` directories, `0640` files, `0770` for `/etc/upn/certs`) so the unprivileged `upn` service account can read its config and write its WebRTC identity, DTLS certificate and pin (`/etc/upn/certs/webrtc.pin`). `upnd` also answers DNS inside the tunnel on the tunnel gateway address (`10.88.0.1`), forwarding queries to the public resolvers in `dns_resolvers` (default `9.9.9.9` (Quad9) with `1.1.1.1` as the second entry and fallback, and DNS-over-HTTPS as a last resort), so clients do not depend on their carrier's DNS. Client records may carry `expires_at` (`upnd -add-client <name> -client-expires-days N`); an expired client cannot authenticate and the controller stops with stage `auth_rejected` on a permanent auth error. `upnd -add-client` updates `clients.json` under a lock with an atomic replace that keeps the file's owner and mode. Server forwarding rules are scoped to the tunnel interface and subnet with connection tracking.

Common commands:

```bash
sudo upn server status
sudo upn server clients
sudo upn server add-client <name>
sudo upn server revoke-client <client_id>
sudo upn server update
sudo upn server update --version v2.0
sudo upn server uninstall
sudo upn server uninstall --purge
```

`sudo upn server update` updates an installed server in place. It downloads the installer (`install.sh`) and the checksum manifest (`checksums.txt`) from the latest GitHub release, verifies the installer's SHA-256 against the manifest (and refuses to run it on a mismatch), then runs the installer non-interactively with stdin from `/dev/null`. The installer replaces `upnd`, `upn` and the systemd unit atomically, restarts `upn-server`, re-applies the UDP socket buffer sysctl drop-in (`/etc/sysctl.d/99-upn.conf`, warning only if the kernel refuses it), and keeps `/etc/upn/server.json`, the server identity/DTLS certificate and `clients.json`, so connected clients do not need to be re-enrolled. It needs root on Linux and the `curl`, `sha256sum` and `bash` tools. Use `sudo upn server update --version v2.0` to install a specific release tag instead of the latest one; `UPN_RELEASE_TAG` pins a tag and `UPN_RELEASE_BASE_URL` points the download at a mirror, as with `install.sh`. Re-run `sudo upn server status` afterwards to confirm the service is up.

To rotate a client's credential/profile, enroll a replacement with `add-client`, securely deliver the new profile, confirm it works, then revoke the old client. Revocation takes effect on the next authentication; active sessions are torn down when the client record is revoked. Server identity rotation changes the Ed25519 identity and DTLS certificate clients trust and requires new `upn://v2` profiles to be distributed securely.

`upn server uninstall` removes the service, unit, binaries, sysctl/tmpfiles drop-ins, and UPN firewall rules. Add `--purge` to also remove `/etc/upn` and the `upn` system user. Back up configuration and client records before purging.

## Security model

The tunnel is a WebRTC peer connection (DTLS 1.2 over UDP) whose server certificate fingerprint (`sha-256:...`) is pinned in the `upn://v2` profile. The profile also carries the server's Ed25519 identity public key and is signed by it, so a client rejects a profile whose endpoints, fingerprint or credentials were altered. The client's ICE credentials are derived from its auth token; the server only creates a session for a valid, non-revoked client, and the client must authenticate on the `ctrl` channel (bound to both DTLS fingerprints) before any `tun`, `dns` or `s-N` traffic is forwarded. The server's forward rules are interface- and subnet-scoped, the egress policy's deny list (loopback, link-local, the server's own addresses) wins over allow rules, and the local IPC channel on Windows adds a nonce/HMAC handshake before a client sends its token.

The server keeps its WebRTC identity (Ed25519), DTLS certificate/key and pin under `/etc/upn/certs`; they are generated at first start only if absent and reused across restarts. The pin is not mutual key-based client authentication: client identity is the token carried inside the DTLS channel, so a compromised client or server is not protected by the pin alone. Forward secrecy comes from DTLS. Obtain profiles through a trusted channel: whoever holds a profile can connect as that client until it is revoked.

## Building from source

Prerequisites include Go 1.26+ (see `core/go/go.mod`), stable Rust (edition 2021), and for Android the Android SDK, NDK and Gradle toolchain plus `gomobile`.

```bash
# Go core
cd core/go
go test ./...
go build -o ../../bin/upnd ./cmd/upnd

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

On every push and pull request, CI runs Go tests with the race detector (including the DTLS ClientHello mimicry tests in `internal/webrtc`), `go vet` and `gofmt` checks; Rust formatting, clippy and tests; Android unit tests and a debug build (after `gomobile bind`); and shell checks. These are automated checks, not substitutes for testing on physical Android devices, Windows hosts, and real networks.

## Android release signing and upgrade note

Release APKs are signed using a stable keystore held in GitHub Actions secrets. APKs from earlier releases that used a randomly generated signing key cannot be updated in place with the stable-key APK. **Export your profile, uninstall the earlier app, install the new APK, and import the profile again.**

Each release APK is signed with APK Signature Scheme v2 and v3 (the Android Gradle Plugin does not add a v1 JAR signature for `minSdk` 24+, and this app targets Android 8.0+). The release certificate is:

```text
Subject:       CN=UPN, OU=UPN, O=UPN, C=IR
SHA-256:       8D:01:E4:2A:ED:04:78:A2:20:B6:00:29:BF:02:08:1B:C9:4E:8B:EB:57:CF:DB:38:A8:78:F5:17:AD:23:A4:07
```

To check a downloaded APK (requires Android build-tools): `apksigner verify --verbose --print-certs UPN-Android-v2.0.apk`.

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
- There is no TCP fallback for the WebRTC tunnel: if UDP is blocked between client and server, the tunnel does not connect. Desync mode is the separate TCP/TLS DPI-bypass path and does not use the server at all.
- Desync mode has no DNS-over-HTTPS yet (plain DNS to the configured resolver, default `1.1.1.1`), and its fake strategy is not yet validated on real Windows hosts (Windows `auto` therefore uses `disorder`).
- Profile DNS settings are applied on Android only; desktop DNS editing is not available.
- Client authentication is token-based inside the DTLS session; mutual client key authentication is not implemented.
- Old `upn://v1/...` profiles are rejected and must be reissued as `upn://v2/...` from the server.
- Traffic shape is not hidden by padding; the DTLS ClientHello mimicry changes only the client's first DTLS flight (Chrome and Firefox DTLS 1.2 fingerprints; there is no iOS/Safari hello).
- Android always asks for confirmation before installing an APK that did not come from Google Play; see [Installing the APK on Android](#installing-the-apk-on-android).

## Acknowledgements

Thanks to [Psiphon-Labs/covert-dtls](https://github.com/Psiphon-Labs/covert-dtls) (MIT) for the DTLS ClientHello mimicry and browser fingerprints vendored in `core/go/internal/dtlsmimic`.

Thanks to [2dust/v2rayNG](https://github.com/2dust/v2rayNG) for Android VPN/tunnel settings design.
Thanks to [QWEA0/Liquid-Glass-Android](https://github.com/QWEA0/Liquid-Glass-Android) (MIT), used as the Android glass UI dependency; to [al1h3n/liquid-rust](https://github.com/al1h3n/liquid-rust) (MIT OR Apache-2.0), used as the desktop glass renderer on top of the [iced](https://github.com/iced-rs/iced) master branch (a patched copy of `iced_wgpu` at that pinned revision lives in `vendor/iced_wgpu`); and to [Wintun](https://www.wintun.net/) (GPL-2.0 with a linking exception) for the Windows TUN driver. Windows TUN activation and Android UI behaviour were inspired by the ideas in Throne and sing-box; no code from those GPL projects was copied.

UPN 2.0's Desync mode (DPI bypass for the TLS ClientHello on Windows and Android) is based on the methods of [xvzc/spoofdpi](https://github.com/xvzc/spoofdpi) (Apache-2.0); its user-space TCP/IP stack uses [gVisor's netstack](https://github.com/google/gvisor) (Apache-2.0); and its socket-level fake/disorder approach is informed by [hufrea/byedpi](https://github.com/hufrea/byedpi) (MIT), with no code copied from it. See [NOTICE](NOTICE) for details.

## Attribution

The per-network endpoint memory, adaptive endpoint racing, probe-failure fallback and DNS poisoning fallback in UPN were **inspired by the ideas** in [DrAlanK/Alan-RIP-Dpi-Windows](https://github.com/DrAlanK/Alan-RIP-Dpi-Windows) (`alan_dpi/engine`, in particular its carrier memory and warm pool ideas). Only the ideas were used: the code in UPN is an independent re-implementation written for UPN's WebRTC-only Go/Rust/Java codebase, no source code was copied from that project, no AGPL-licensed code is included, and UPN-Core remains licensed under Apache-2.0. UPN does not use that project's name or logo. See [NOTICE](NOTICE) for details.

## License

Licensed under the [Apache-2.0](LICENSE) License.
