# Historical snapshot — superseded by the WebRTC-only 1.0 behavior documented in `SECURITY_MODEL.md` and `CHANGELOG.md`; findings below describe the earlier audited state (the legacy WSS/TCP transports and DPI code it mentions were removed in M8).

# UPN-Core Repository Audit

Audit date: 2026-12-28
Scope: `core/go/`, `apps/desktop/`, `apps/terminal/`, `apps/shared/`, `apps/android/`, `protocol/`, `server/`, `packaging/`, `.github/workflows/`.

This audit was performed against the real implementation, not the README. The working VPN data path was identified before any change:

- Desktop/CLI (`core/go/internal/controller/controller.go`, `core/go/transport/transport.go`): endpoint TCP probe → local SOCKS5/HTTP proxy on `127.0.0.1:0` → Windows WinINet system proxy → per-connection plain TCP to the server with a `UPN1 <peer> <client> <target>` control line. This is the path the owner confirmed as working and fast, and it is preserved.
- Android (`apps/android/.../UpnVpnService.java`): `VpnService` TUN → `UPN2 <peer> <client>` handshake → length-prefixed raw IPv4 frames over TCP → server `RawServer` NAT/TUN. Also preserved.

Severity legend: CRITICAL = exploitable with major impact; HIGH = serious security/reliability defect; MEDIUM = real defect with limited impact; LOW = minor; INFO = observation/architecture note. Status refers to this stabilization branch (`stabilization/audit-fixes`).

## Confirmed defects — fixed

### H-1 (HIGH, security) Server accepted a client ID as proof of identity
- Files: `core/go/cmd/upnd/main.go` (`isAuthorizedClient`, `handleServerTunnelConn`, `handleRawTunnelConn`); `apps/terminal/src/server_mgmt.rs` (`ClientRecord`, `create_and_register_client`); `apps/android/.../Profile.java`, `UpnVpnService.java`, `ProfileImporter.java`; `core/go/transport/transport.go`; `core/go/internal/controller/controller.go`.
- Problem: `UPN2`/`UPN1` headers carried only a `client_id`. `upn server install` generated a 192-bit `auth_token` and embedded it in the exported profile, but `ClientRecord` never stored it and `upnd` never checked it. Anyone who saw a client UUID (logs, screenshots, shared config) could obtain a tunnel or proxy session.
- Repro: take an existing profile's `client_id`, connect with `UPN2 <peer> <client_id>`; the server reserves a VPN address and forwards traffic.
- Fix: enrollment records now carry `auth_token_sha256`; `upnd` requires the presented token on records that have a hash, compares it in constant time, validates the hex format, and keeps accepting records without a hash so existing installations keep working during rollout. `UPN1` gained an optional 5th field and `UPN2` an optional 4th field. Clients send the token when the profile has one and retry the legacy header when an older `upnd` answers `ERR invalid_header`. A new reserved `UPN1 ... -` target lets the client verify the authenticated control path without dialing any destination.
- Tests: `core/go/cmd/upnd/main_test.go` (`TestAuthorizedClientTokenBinding`, `TestUPN2HandshakeRequiresBoundToken`, `TestUPN1ForwardsForAuthorizedTokenWhenAllowed`, `TestUPN1LegacyHeaderCompatibleWithLegacyEnrollment`, `TestUPN1RejectsWrongTokenAndBadTargets`); `core/go/transport/transport_test.go`; `core/go/internal/controller/controller_test.go`; `apps/terminal/src/server_mgmt.rs` tests.
- Residual note: identity is still a bearer token (shared secret), not asymmetric proof. `client_credentials.public_key` remains a placeholder `pk-<uuid>`; see Remaining risks.

### H-2 (HIGH, security) UPN1 forwarding was an unrestricted egress proxy
- Files: `core/go/cmd/upnd/main.go` (`handleServerTunnelConn`); new `core/go/internal/netpolicy/policy.go`.
- Problem: any authorized client could ask the server to connect to `127.0.0.1:*`, the server LAN, cloud metadata (`169.254.169.254`), or internal hosts. A compromised client became an SSRF pivot into the server network.
- Repro: `UPN1 <peer> <client> 169.254.169.254:80` returned `OK` and relayed the response.
- Fix: `netpolicy.Policy` denies non-global-unicast and special-use ranges (loopback, RFC1918, CGNAT, link-local/metadata, MULTICAST, documentation/reserved, IPv6 ULA/link-local/multicast). Hostnames are resolved by the server and **the resolved allowed IP is dialed**, preventing DNS-rebinding bypass. Server config gains optional `allow_private_targets` and `allowed_target_cidrs`. Invalid CIDRs fall back to the strict policy.
- Tests: `core/go/internal/netpolicy/policy_test.go`; `core/go/cmd/upnd/main_test.go` (`TestUPN1DestinationPolicy`, `TestUPN1ForwardsForAuthorizedTokenWhenAllowed`).
- Performance: policy check benchmark 93.6 ns/op, 0 allocations (per connection, not per packet).

### H-3 (HIGH, security) UPN2 raw tunnel allowed source spoofing and private destinations
- Files: `core/go/internal/servervpn/raw_linux.go` (`RawServer.Handle`, new `acceptsClientPacket`), `raw_other.go`, `core/go/cmd/upnd/main.go`.
- Problem: client-supplied IP packets were written to the shared TUN device without checking the source address or destination. A client could spoof another client's VPN IP or reach the server's private networks through the kernel forwarding path that `upnd` enables for NAT.
- Fix: each packet must have source equal to the client's reserved VPN IP and a destination permitted by the egress policy before it reaches TUN.
- Tests: `core/go/internal/servervpn/raw_tunnel_linux_test.go` (`TestRawTunnelDropsSpoofedSourceAndPrivateDestination`).

### H-4 (HIGH, reliability/security) Windows system proxy restore was incomplete and unsafe
- Files: `core/go/internal/sysproxy/*` (rewritten: `manager.go`, `sysproxy_windows.go`, `sysproxy_unix.go`).
- Problems found:
  1. Only `ProxyEnable` and `ProxyServer` were captured. `ProxyOverride` was overwritten with a hardcoded value and never restored; `AutoConfigURL` was not captured.
  2. State lived only in process memory: a crash, forced kill, or restart left the WinINet proxy pointing at a dead local port (no internet).
  3. `Disable()` blindly restored stale values over settings the user or another application changed in the meantime.
  4. A failed `ProxyServer` write after `ProxyEnable=1` left a half-applied state.
- Fix: a write-ahead transaction (`%LOCALAPPDATA%\UPN\sysproxy-transaction.json`, atomic temp+rename, 0600) records the full previous snapshot (`ProxyEnable`, `ProxyServer`, `ProxyOverride`, `AutoConfigURL`, including value presence) before applying. On disable or next start (`sysproxy.RecoverIfNeeded`, called from `NewController`), restore happens **only if** the active proxy still equals the UPN value; otherwise the newer user/app configuration is kept and the transaction is discarded. Apply failures roll back immediately. `Notify()` (WinINet `INTERNET_OPTION_SETTINGS_CHANGED`/`REFRESH`) is called on every change. WinHTTP is untouched.
- Tests: `core/go/internal/sysproxy/manager_test.go` (10 tests via an in-memory backend: exact restore, no-transaction no-op, crash recovery, newer-settings protection, apply rollback, backup failure, corrupt transaction). Windows backend cross-compiled (`GOOS=windows go build ./...`) but **not executed on a real Windows host** — see Remaining risks.

### H-5 (HIGH, security) IPC token, socket, and named-pipe hardening
- Files: `core/go/internal/ipc/token.go`, `token_unix.go`, `token_windows.go`, `server.go`, `server_windows.go`, `core/go/cmd/upnd/main.go`, `apps/shared/src/ipc.rs`.
- Problems: `loadOrCreateToken` accepted any file whose first 64 bytes existed (no format, permission, ownership, or symlink checks); Unix fallback socket lived at a predictable path in world-writable `/tmp`; a second daemon would remove a live socket; the Windows named pipe had no restricted DACL (any local account could connect); there was no limit on authentication attempts or concurrent clients.
- Fix: tokens must be a regular file owned by the current user with no group/other permissions (tightened when possible, rejected if symlinked/foreign), malformed tokens are rotated atomically; Windows token file and named pipe get a protected DACL limited to the current user, SYSTEM and Administrators; Unix socket dir is created/verified 0700, socket 0600, live sockets are never stolen (stale socket detection), fallback path is per-user `/tmp/upn-<uid>/`; Windows enforces a single instance via mutex; connections are capped at 64 and closed after 5 failed auth attempts. Rust client path resolution matches the new Go fallback.
- Tests: `core/go/internal/ipc/token_test.go` (token creation/rotation/permissions, symlink rejection, socket privacy, single-instance refusal, auth-failure disconnect).
- Residual note: the token is still read from disk on each request by the Rust client (no rotation notification); existing installs' token files are validated/tightened in place.

### H-6 (HIGH, supply chain) Installer executed unverified code and binaries
- Files: `server/installer/install.sh`, `.github/workflows/release.yml`, `README.md`.
- Problems: recommended flow was `curl … | sudo bash`; release binaries, the systemd unit fetched from `raw.githubusercontent.com`, and the installer itself were never verified; partial installs could leave broken/missing binaries.
- Fix: piped execution is refused with a safe download/verify/run procedure; a downloaded installer verifies itself against `checksums.txt` before doing anything; the release path downloads `checksums.txt` first, verifies `upnd`, `upn` and `upn-server.service` **before modifying the system**, installs atomically with backup and rolls back on failure; optional detached manifest signature verification via `UPN_RELEASE_GPG_KEY`. Release workflow now uploads `install.sh`, `upn-server.service`, and a `checksums.txt` generated from the published assets.
- Tests: `bash -n server/installer/install.sh`; checksum verification path exercised logically with generated manifests (no live release asset test possible from this sandbox).

### M-1 (MEDIUM, reliability) Connection state machine races and false Connected state
- Files: `core/go/internal/controller/controller.go`, `core/go/transport/transport.go`.
- Problems: `Disconnect()` during `Connecting` could be overwritten later by the stale attempt's `failConnect` (state flipped back to `Error`); cancel produced `Error` instead of `Disconnected`; resources from an aborted attempt could remain active; `Connected` was based solely on a TCP connect probe; `active_transport` reported `allowed_transports[0]` (e.g. `quic`) while the actual path was plain TCP with UPN1 framing.
- Fix: per-attempt generation token (`connectGen`) guards every side effect; `Disconnect`/`CancelConnect` invalidate the attempt, wait for it to finish, then tear down; `CancelConnect` ends in `Disconnected`; `performConnect` now performs a real authenticated UPN1 control handshake (`VerifySession`, target `-`) before reporting `Connected`, sets `SessionVerified`, reports `active_transport = "upn1_tcp"`, and keeps working with legacy servers while marking `session_verified=false`.
- Tests: `core/go/internal/controller/controller_test.go` (6 tests), `core/go/transport/transport_test.go` (5 tests).

### M-2 (MEDIUM, correctness) TUN mode reported simulated Connected state
- Files: `core/go/tunnel/tunnel.go`, `core/go/internal/controller/controller.go`.
- Problem: `PrepareAndActivate` only set `Active=true`; no adapter, routes, DNS, or packet path ever existed, yet the UI showed Connected/TUN with a fake status. Switching mode while connected stopped the local proxy but left the system proxy pointed at it.
- Fix: `PrepareAndActivate` now returns `ErrNotImplemented`; `SetMode(ModeTUN)` returns that error, mode changes while connected are rejected with a clear message, diagnostics report TUN as not implemented. The working System Proxy mode is untouched.
- Tests: `TestTUNModeIsRejectedInsteadOfSimulated`.

### M-3 (MEDIUM, security) DNS validation weak
- Files: `core/go/internal/dns/dns.go`, new `dns_test.go`; Android `DnsConfig.java`.
- Problem: `0.0.0.0`, loopback, multicast, link-local and CGNAT addresses passed validation; duplicate primary/secondary accepted.
- Fix: reject non-unicast/reserved resolver addresses and duplicate secondaries with clear messages, on both Go Core and Android.
- Tests: `core/go/internal/dns/dns_test.go`, `apps/android/.../DnsConfigTest.java`.

### M-4 (MEDIUM, feature gap, mandatory) Android DNS configuration (spec section 9.5)
- Status: implemented — see `docs/STABILIZATION_REPORT.md` section "Android DNS". Files: `DnsConfig.java`, `DnsPrefs.java`, `Profile.java`, `ProfileImporter.java`, `TunnelState.java`, `UpnVpnService.java`, `MainActivity.java`, `activity_main.xml`, `DnsConfigTest.java`.

### L-1 (LOW, code quality) Rust workspace failed `cargo fmt`/`clippy -D warnings`
- Fix: formatted the workspace and fixed the reported lints (derivable `Default`, unused manifest `authors`, redundant reference, too-many-arguments/allow attributes, single-iteration loop, crate-conditional dead-code). No behavior change except replacing a one-iteration `while let` tray poll with `if let` (identical behavior).

### L-2 (LOW) Go formatting
- `gofmt -w` applied to the Go module (whitespace only in `internal/config/upn_config.go`, etc.).

## Confirmed defects / gaps — NOT fixed (documented honestly)

### C-1 (CRITICAL, remaining) No transport encryption or genuine protocol implementation
- Files: `core/go/cmd/upnd/main.go` (`startServerListeners`), `core/go/transport/transport.go`, `apps/android/.../UpnVpnService.java`.
- Evidence: `quic_port` starts a UDP loop that echoes datagrams back (an echo responder, also a potential UDP reflection/amplification source); `tcp_tls_port`, `ws_port`, `relay_port` and `quic_port` all call the same plain-TCP `listenTCP` handler; there is no TLS listener, no HTTP Upgrade/WebSocket handshake, no QUIC library; `tls_cert_path`/`tls_key_path` from `server.json` are never read; `UPN1`/`UPN2` framing travels unencrypted over TCP. The README/config labels (`tcp_tls`, `ws_tls`, `quic`) do not match the implementation, and `active_transport` previously repeated those labels (fixed for the client status, not the listener names).
- Impact: a network observer can read tunneled plaintext traffic and injection is possible; the server is not the encrypted VPN the names imply.
- Why not fixed here: adding TLS/QUIC requires a versioned handshake and coordinated client+server+Android rollout. The owner's deployed server/clients currently depend on the plain `UPN1`/`UPN2` wire format; changing it in this pass would break the confirmed working connection. Recommended next step: add a TLS listener behind an explicit server config flag, pin certificates in the profile, and negotiate it via a protocol version bump while keeping the legacy listener for migration.

### C-2 (CRITICAL/HIGH, remaining) Desktop TUN data plane is absent
- Only the reported state was corrected; implementing a real Wintun/Linux TUN data plane is a separate feature and was not attempted.

### C-3 (MEDIUM, remaining) Per-profile DNS override in Go Core
- Android implements profile override > app custom > server-provided > automatic. Go Core's DNS manager has application-level custom and server defaults only; per-profile override storage was not added to `profile.Store`/IPC (Android's UPN2 path passes profile id from its own store and enforces precedence locally).

### C-4 (MEDIUM, remaining) Android DNS device verification
- IPv6 DNS servers are validated, persisted and displayed, but are intentionally **not** written to `VpnService.Builder.addDnsServer()` because UPN2 carries IPv4 only; an IPv4 primary is required and the UI states why. IPv6 traffic is captured with a `::/0` sink route and dropped, preventing IPv6 leaks.
- Live DNS changes re-establish the Android VPN interface on the existing protected TCP socket (the Android VPN API requires `Builder.establish()` for DNS changes); this is a brief interface swap, not a full server reconnect. If the new resolver cannot be reached/answered through the tunnel within 2×2.5 s, the previous interface is restored and an error is shown; preferences are not advanced.
- No physical device/emulator was available, so resolver timeout, Wi-Fi↔cellular handoff, process-kill recovery and actual Android DNS resolution were verified by code paths and JVM unit tests only — on-device tests remain required.

### C-5 (LOW/MEDIUM, remaining) Windows runtime verification
- Registry and ACL code compiles for `windows/amd64` but was not executed on Windows. Real Windows 10/11 testing is required for proxy restore, crash recovery, named-pipe ACL and reboot behavior.

### C-6 (LOW, remaining) Release signing is opt-in
- `checksums.txt` is published from the same GitHub release (integrity against corruption/mixups, not against a compromised release account). Signature verification is implemented as a hook (`UPN_RELEASE_GPG_KEY` + `checksums.txt.sig`) but the workflow does not sign yet because no signing key/secret exists in the repository.

### C-7 (INFO) Server echo UDP listener
- Unchanged to avoid altering advertised ports; flagged with C-1 because an unauthenticated UDP echo can be abused as a reflector. Recommend removing or authenticating it when the transport work happens.

### C-8 (INFO) Other audited areas with no confirmed defect found in this pass
- `core/go/internal/config/upn_config.go`: Argon2id bounds, salt/nonce length checks, URI length limit, fingerprint validation and Go/Rust interop tests already present and passing.
- `apps/shared/src/cryptography.rs`: canonical JSON and AEAD handling consistent with Go; unchanged.
- Relay session lifecycle/limits and peer revocation beyond `clients.json` `revoked` are not implemented as separate relay service (relay shares the UPN1 listener; auth + egress policy now cover it, but there are no per-client connection limits).
