<p align="center">
  <img src="assets/upn-logo.png" alt="UPN" width="140">
</p>

<h1 align="center">UPN — Ultimate Private Network</h1>

<p align="center">
  <a href="https://github.com/dashbehrad/UPN-Core/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/dashbehrad/UPN-Core?style=for-the-badge&label=release&color=2f4858"></a>
  <img alt="Platforms" src="https://img.shields.io/badge/platforms-Windows%20%C2%B7%20Linux%20%C2%B7%20Android-0f766e?style=for-the-badge">
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-2f4858?style=for-the-badge"></a>
</p>

<p align="center"><sub>A self-hosted private tunnel — Go core · Rust desktop &amp; terminal · Android VPN app</sub></p>

---

UPN connects your devices to an exit server you run yourself. Everything travels through one encrypted WebRTC (UDP) tunnel, so the exit IP is always your server's IP.

> **Version 2.0 — Smart TUN.** The WebRTC tunnel now reshapes its DTLS handshake (split, reordered, with a decoy or junk) so DPI cannot block it, while the data path stays full speed. Smart TUN is the default mode on Windows and Android; System Proxy, plain TUN and WebRTC TUN remain available. The standalone Desync mode and the old TCP/WSS transports are gone. Details: [docs/SMART_TUN.md](docs/SMART_TUN.md) · [docs/CHANGELOG.md](docs/CHANGELOG.md).

## Quick start

### 1. Server (Ubuntu/Debian)

```bash
curl -fsSLO https://github.com/dashbehrad/UPN-Core/releases/latest/download/install.sh
curl -fsSLO https://github.com/dashbehrad/UPN-Core/releases/latest/download/checksums.txt
sha256sum --ignore-missing -c checksums.txt
sudo bash install.sh
```

The wizard opens one UDP port (default `443`, alternates `8443`, `2053`), creates the server's WebRTC identity and DTLS certificate under `/etc/upn/certs`, raises the UDP socket buffers, sets `"handshake_mtu": 64` in `/etc/upn/server.json`, and prints the enrollment profile. Keep the profile private while you move it to your devices.

The installer fails closed if `checksums.txt` is missing; set `UPN_RELEASE_GPG_KEY` to verify a signed manifest. It never builds a branch: a source build needs `UPN_ALLOW_SOURCE_BUILD=1` and a pinned `UPN_SOURCE_REF` (a release tag or a full commit).

### 2. A client profile

```bash
sudo upn server add-client <name>
```

The command prints a `upn://v2/...` profile. Import it in the Windows or Android app, or with `upn import <uri-or-file>` / `upnd -import-profile '<uri>'`. Old `upn://v1/...` profiles are rejected; reissue a v2 profile.

## Clients

### Windows

Run `UPN-Setup-x64.exe` from the [latest release](https://github.com/dashbehrad/UPN-Core/releases/latest). It installs the desktop app, `upn` and `upnd`. The app asks for administrator rights on launch (TUN needs it to create the Wintun adapter). The **UPN** adapter is a Wintun Ethernet adapter (visible in `ncpa.cpl` and `Get-NetAdapter -Name UPN`), and activation problems are logged to `%LOCALAPPDATA%\UPN\upnd.log` and shown on Home when the app falls back to System Proxy.

- **Connection modes:** Smart TUN (default), TUN, System Proxy. If the TUN adapter cannot be activated, the app falls back to System Proxy and shows why.
- **Smart TUN card** in Settings: strategy (Auto / Split / Disorder / Fake / Junk / Off), handshake MTU, fake TTL, junk count, **Save** and **Test** (a real Smart TUN handshake to your server).
- **Ping** on Home sends a real ping through the active tunnel and shows the round-trip time or the reason it failed.
- In TUN modes an outbound IPv6 firewall rule and an NRPT rule pin traffic and DNS to the tunnel while it is active; in System Proxy mode the PAC URL is restored on disconnect. There is no firewall kill switch (`kill_switch` is always `false`).

### CLI / TUI (Windows and Linux)

Run `upn` with no arguments for the terminal UI (press `M` to cycle System Proxy → TUN → Smart TUN), or use:

```bash
upn status
upn connect
upn connect --proxy-env
upn disconnect
upn profiles
upn import <uri-or-file>
upn diagnose
upn endpoints
upn endpoint-lock 8443
upn clienthello [auto|chrome|firefox|off]
upn version
```

On Linux, `upn` and `upnd` provide a local SOCKS5/HTTP proxy on `127.0.0.1`. With root or `CAP_NET_ADMIN` and `/dev/net/tun`, the core installs catch-all routes, black-holes IPv6 and points the resolver at the tunnel DNS, restoring everything on disconnect. Without those privileges TUN fails and the controller keeps the local proxy (`system_proxy_unsupported` in `fallback_reason`). Linux releases ship the CLI and core only.

### Android

Download `UPN-Android-v2.0.apk` from the [latest release](https://github.com/dashbehrad/UPN-Core/releases/latest) on the phone.

1. Open the downloaded file from the notification or the Files app.
2. If Android blocks the install, tap **Settings** on the prompt and turn on **Allow from this source**, then open the APK again.
3. If Play Protect shows **Unsafe app blocked**, tap **More details → Install anyway** (some builds offer **Scan app** first).
4. Upgrading from a build signed with an earlier random key: uninstall it first, then install and import your profile again. Builds signed with the current release key update in place and keep profiles.

**Why "unknown source"?** Android only trusts Play Store apps by default. UPN is distributed from GitHub and signed with its own release key, so the phone asks you to confirm. The release APK is signed with the project key (v2 + v3 schemes), has a newer `versionCode`, is not debuggable and targets API 34. No app code can remove this system prompt.

- **Smart TUN is the default mode** (no root). The app brings up an IPv4-only `VpnService` interface (MTU 1100–1500, default 1280, no IPv6) and hands it to the Go core's WebRTC session; the DTLS handshake is shaped with the saved Smart TUN settings. **WebRTC TUN** sends the handshake untouched.
- **Smart TUN card** in Settings: strategy, handshake MTU (32–1200), fake TTL (1–64), junk count (0–16), **Save** and **Test** (opens a real Smart TUN WebRTC session to your active profile's server; disabled while the VPN is connected because the test socket is not protected).
- **Bypass LAN** is off by default: every IPv4 destination goes through the VPN until you enable it. Split tunneling matches exact package names.
- **DNS** goes through the tunnel: `upnd` answers on the gateway (`10.88.0.1`), forwarding to `dns_resolvers` (default Quad9 `9.9.9.9`, then `1.1.1.1`). The app's fallback resolver is `9.9.9.9`.
- After connecting, the app checks its egress IP at `https://api.ip.sb/geoip` and reports it, or "handshake only — data path not verified". If no traffic returns for 10 s it keeps the interface up, marks the data path failed and points to Android's "Block connections without VPN" setting.
- **Ping** runs inside the active tunnel. The UI uses [Liquid-Glass-Android](https://github.com/QWEA0/Liquid-Glass-Android) (MIT): glass Connect toggle, cards, and a draggable glass tab bar.

## Transport

UPN is WebRTC-only. The server listens on a single UDP port (`webrtc_port`, default `443`; alternates `8443`, `2053`) and accepts WebRTC Direct-style sessions: the client builds the server's SDP from the `upn://v2` profile (address, port, DTLS fingerprint), sends a STUN binding request whose credentials derive from its auth token, and authenticates on the `ctrl` channel (bound to both DTLS fingerprints) before any `tun`, `dns` or `s-N` traffic is forwarded. Each client can hold at most 4 live sessions; revoking a client closes them.

- **Tunnel MTU** 1100–1500 bytes (default 1280), MSS clamped at MTU − 40.
- **DTLS ClientHello mimicry** (`core/go/internal/dtlsmimic`, from Psiphon-Labs/covert-dtls, MIT): the client's first flight is a captured Chrome or Firefox DTLS 1.2 ClientHello. The **ClientHello profile** setting picks `auto` (default), `chrome`, `firefox` or `off`; stored in `endpoint-memory.json`, overridable with `UPN_DTLS_CLIENTHELLO`.
- **Smart TUN** (`core/go/internal/smarttun`): only the DTLS handshake records at epoch 0 are reshaped on the client's outer UDP socket; STUN and application data pass untouched, so speed is unaffected. Strategies: `auto` (default; disorder on Windows/Android, split elsewhere), `split`, `disorder`, `fake` (a browser ClientHello with a low TTL sent first, never reaching the server), `junk` (random datagrams first), `off` (plain TUN). Settings: `handshake_mtu` (default 64, 32–1200), `fake_ttl` (default 4, 1–64), `junk_count` (default 0, 0–16; 3 for `junk`). Stored in `endpoint-memory.json`, exposed as IPC `get_smarttun` / `set_smarttun` / `test_smarttun`.
- **Server side:** `"handshake_mtu"` at the top level of `/etc/upn/server.json` (default 1200 when absent, valid 32–1200) makes the server fragment its own handshake the same way. `install.sh` adds `64` on fresh installs and updates when the key is missing; it never overwrites an existing value.
- **Local fork:** `core/go/third_party/pion-webrtc` is pion/webrtc v4.2.32 (MIT) with `SettingEngine.SetDTLSHandshakeMTU` added; see `UPN_PATCH.md` there.

## Endpoint memory

Port 443 can be blocked while `8443` or `2053` works, so the core remembers **per network** which endpoint of the profile works and how fast it was (`endpoint-memory.json`; Linux `~/.config/upn/` or `/etc/upn/` as root, Windows `%LOCALAPPDATA%\UPN\`, Android app files). Ordering prefers endpoints that succeeded on this network, with exponential cooldown on failures; adaptive racing staggers the next endpoint by twice its EMA latency (0.7–2.5 s); if a session connects but the in-tunnel probe gets no answer, the next endpoint is tried within the same connect. The memory key is interface + gateway (or subnet), overridable with `UPN_NETWORK_KEY`; `UPN_NETMEMORY=0` turns learning off; `UPN_NETMEMORY_PATH` overrides the file. `upn endpoints` prints the table; `upn endpoint-lock 8443` (or `host:port`, or `auto`) forces one endpoint.

## Server administration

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

`sudo upn server update` downloads the installer and `checksums.txt` from the latest release, verifies the installer's SHA-256, runs it non-interactively, replaces `upnd`, `upn` and the systemd unit, restarts `upn-server` and keeps `/etc/upn/server.json`, the certificates and `clients.json`. `UPN_RELEASE_TAG` pins a tag and `UPN_RELEASE_BASE_URL` points at a mirror. `uninstall` removes the service, unit, binaries, drop-ins and firewall rules; `--purge` also removes `/etc/upn` and the `upn` user.

`server.json` needs only `webrtc_port`, optional `webrtc_alt_ports`, `public_endpoint`, optional `webrtc_dtls_cert_path` / `webrtc_dtls_key_path`, `handshake_mtu`, and `dns_resolvers`. Legacy keys (`ws_port`, `tcp_tls_port`, `quic_port`, `relay_port`, `tls_cert_path`, `tls_key_path`) are ignored with a warning. The tunnel subnet is `10.88.0.0/24`; `/dev/net/tun` is `0660 root:upn` via tmpfiles.d; `/etc/upn` is `root:upn` (`0750` dirs, `0640` files, `0770` certs). `upnd` answers DNS inside the tunnel on `10.88.0.1` (default upstreams `9.9.9.9` then `1.1.1.1`, DoH as last resort). Client records may carry `expires_at` (`upnd -add-client <name> -client-expires-days N`; profiles import with `upnd -import-profile '<uri>'`).

## Security model

The tunnel is a DTLS 1.2 connection over UDP whose server certificate fingerprint (`sha-256:...`) is pinned in the `upn://v2` profile. The profile also carries the server's Ed25519 identity key and is signed by it, so altered profiles are rejected. Client identity is the token carried inside the DTLS channel; revoking a client record closes its sessions. The server's forward rules are interface- and subnet-scoped, and its egress deny list (loopback, link-local, its own addresses) wins over allow rules. Forward secrecy comes from DTLS; whoever holds a profile can connect as that client until it is revoked.

## Building from source

Go 1.26+ (see `core/go/go.mod`), stable Rust, and for Android the Android SDK, NDK, Gradle and `gomobile`.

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

CI runs on every push: Go tests with the race detector, `go vet`, `gofmt`; Rust fmt, clippy and tests; Android unit tests and a debug build after `gomobile bind`; shell checks.

## Android release signing

Release APKs are signed with a stable keystore held in GitHub Actions secrets. APKs from earlier builds that used a random key cannot update in place: export your profile, uninstall, install the new APK, import the profile again. Each APK carries v2 and v3 signatures. Release certificate:

```text
Subject:       CN=UPN, OU=UPN, O=UPN, C=IR
SHA-256:       8D:01:E4:2A:ED:04:78:A2:20:B6:00:29:BF:02:08:1B:C9:4E:8B:EB:57:CF:DB:38:A8:78:F5:17:AD:23:A4:07
```

Check a download with `apksigner verify --verbose --print-certs UPN-Android-v2.0.apk`. Pushing a `v*` tag runs the release workflow, which needs the secrets `UPN_KEYSTORE_BASE64`, `UPN_KEYSTORE_PASSWORD`, `UPN_KEY_ALIAS` and `UPN_KEY_PASSWORD`. Create the keystore with `keytool -genkeypair -keystore upn-release.jks -alias upn -keyalg RSA -keysize 2048 -validity 10000` and encode it with `base64 -w0 upn-release.jks`.

## Limitations

- Linux has no TUN mode or system-proxy integration; use the local proxy and `upn connect --proxy-env`.
- There is no TCP fallback: if UDP is blocked between client and server, the tunnel does not connect. Smart TUN shapes only the DTLS handshake; if all DTLS handshakes are blocked, no strategy is guaranteed to pass (try the others and the Test button).
- Profile DNS settings apply on Android only; desktop DNS editing is not available.
- Client authentication is token-based inside DTLS; mutual client key authentication is not implemented.
- `upn://v1/...` profiles are rejected; reissue them as `upn://v2/...`.
- Traffic shape is not hidden by padding; ClientHello mimicry covers Chrome and Firefox DTLS 1.2 only.

## Acknowledgements

UPN builds on [Pion](https://github.com/pion/webrtc) (MIT, with a local fork for the handshake MTU), [Psiphon-Labs/covert-dtls](https://github.com/Psiphon-Labs/covert-dtls) (MIT, DTLS ClientHello mimicry), [Wintun](https://www.wintun.net/) (GPL-2.0 with linking exception), [al1h3n/liquid-rust](https://github.com/al1h3n/liquid-rust) (MIT OR Apache-2.0) on [iced](https://github.com/iced-rs/iced) master (patched `iced_wgpu` in `vendor/iced_wgpu`), [QWEA0/Liquid-Glass-Android](https://github.com/QWEA0/Liquid-Glass-Android) (MIT), and [2dust/v2rayNG](https://github.com/2dust/v2rayNG) for Android VPN settings design. Windows TUN activation and Android UI behaviour were inspired by Throne and sing-box; no GPL code from them was copied.

Smart TUN's handshake shaping is based on the methods of [xvzc/spoofdpi](https://github.com/xvzc/spoofdpi) (Apache-2.0) and [hufrea/byedpi](https://github.com/hufrea/byedpi) (MIT), and its junk packets on the idea in [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go) (MIT); no code was copied from them. The endpoint memory, endpoint racing and DNS poisoning fallback were inspired by ideas in [DrAlanK/Alan-RIP-Dpi-Windows](https://github.com/DrAlanK/Alan-RIP-Dpi-Windows) (AGPL-3.0; ideas only, no code). See [NOTICE](NOTICE) for details.

## License

Licensed under the [Apache-2.0](LICENSE) License.
