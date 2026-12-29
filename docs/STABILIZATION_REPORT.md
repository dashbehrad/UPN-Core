# Historical report — superseded by the WebRTC-only 1.0 behavior (the legacy transports were removed in M8); the test results below are not current verification, and the earlier `clippy` pass claim was not confirmed.

# UPN-Core Stabilization Report

Date: 2026-12-28
Branch: `stabilization/audit-fixes` (base `982b8eb` on `main`)

## Summary

The existing working VPN paths were identified and preserved: the desktop System Proxy path (`LocalProxy` → plain TCP UPN1 relay) and the Android UPN2 raw IPv4 tunnel. Changes were limited to verified security, reliability, supply-chain and Android DNS (section 9.5) work. The single largest remaining risk — transports named `tcp_tls`/`ws_tls`/`quic`/`relay` are plain TCP (and the UDP QUIC port is an echo responder) with no encryption — is documented in `docs/BUG_AUDIT.md` (C-1) and intentionally not changed because a TLS/QUIC migration breaks the currently working client/server wire protocol and needs a coordinated release.

## Bugs discovered and fixed

| ID | Severity | Area | Status |
|----|----------|------|--------|
| H-1 | HIGH | Tunnel auth accepted client ID as proof of identity | Fixed with token binding, constant-time compare, legacy compatibility, verification handshake; tests |
| H-2 | HIGH | UPN1 forwarding = unrestricted egress proxy (loopback/metadata/LAN) | Fixed via `netpolicy` resolve-and-dial policy; tests |
| H-3 | HIGH | UPN2 accepted spoofed source IPs and private destinations | Fixed source validation + egress filter; tests |
| H-4 | HIGH | Windows system proxy restore incomplete, crash-unsafe, clobbers newer settings | Fixed transactional snapshot/backup/recovery; tests (fake backend); Windows needs real-host validation |
| H-5 | HIGH | IPC token/socket/pipe permissions, no limits | Fixed token checks/rotation, DACL, per-user socket dir, single-instance, limits; tests |
| H-6 | HIGH | Installer/checksums unverified, piped `curl | bash` | Fixed verified manifest flow, self-check, atomic install + rollback, release manifest job |
| M-1 | MEDIUM | Controller connect/disconnect races, false Connected, wrong transport label | Fixed generation guard, verified session, `upn1_tcp`, cancel→Disconnected; tests |
| M-2 | MEDIUM | TUN mode was simulated | Fixed honest `ErrNotImplemented`, mode-change guard |
| M-3 | MEDIUM | DNS validation accepted unusable addresses | Fixed Go + Android validation; tests |
| M-4 | MEDIUM (mandatory feature) | Android had no DNS configuration | Implemented section 9.5 (details below) |
| L-1/L-2 | LOW | Rust fmt/clippy gate failures, Go formatting | Fixed; workspace `cargo fmt --check` and `clippy -D warnings` pass |

Not fixed (documented): C-1 transport encryption/protocol mismatch and UDP echo listener; C-2 desktop TUN data plane; C-3 Go Core per-profile DNS storage; C-6 release signing key; on-device verification items.

## Android DNS (section 9.5) — what was built

- **Settings UI** (`activity_main.xml`, `MainActivity.java`): dedicated DNS card with Automatic/Custom radio, Primary/Secondary IPv4, Primary/Secondary IPv6, "Add secondary DNS"/"Remove secondary DNS" toggle, "Save DNS", "Restore defaults", per-profile override checkbox, scope hint, active DNS display, inline validation/apply feedback (accessibility live region).
- **Validation** (`DnsConfig.java`): strict literal IPv4/IPv6 (no hostnames, no malformed/leading-zero octets, no zone IDs), rejects empty required fields, duplicate secondaries, secondary without primary, and non-unicast resolver addresses (loopback/link-local/multicast/unspecified). Custom mode requires a Primary IPv4 because UPN2 carries IPv4 only; an IPv6-only custom config gets an explicit error rather than silent fallback.
- **Precedence** (`DnsConfig.resolveEffective`): profile-level override > application custom DNS > server-provided DNS (handshake `dns` field, else profile `dns_defaults.primary_v4`) > automatic fallback `1.1.1.1`. Effective config, source and IPv6 notes are displayed in the app.
- **Persistence** (`DnsPrefs.java`): application-wide config JSON, per-profile override map keyed by profile id, restore defaults (app-wide reset or remove profile override), and a live-update transaction marker.
- **VPN integration** (`UpnVpnService.java`): DNS servers are applied with `VpnService.Builder.addDnsServer()` when the VPN interface is established; `0.0.0.0/0` routes full IPv4 traffic through the tunnel; an IPv6 sink address plus `::/0` route captures IPv6 traffic/DNS and drops it (IPv6 leak protection on IPv6-capable networks). `setBlocking(false)` and existing MTU/address behavior unchanged.
- **Live updates while connected**: validate → re-establish the VPN interface with the new DNS on the existing protected TCP socket (tunnel session preserved) → send a real DNS A query (unprotected socket, so it follows the tunnel) to the new primary resolver twice with 2.5 s timeout → on success persist preferences and update active DNS; on failure re-establish the previous interface, keep previous DNS, do not persist the new config, and show the error. TUN reads are generation-tagged so old readers exit without triggering tunnel failure; in-flight netRx writes tolerate the swap.
- **Restoration/crash handling**: DNS is cleared from active state on disconnect, VPN revocation, and process death; a stale transaction marker is discarded on service start because preferences are only advanced after verification.
- **Per-profile override** is stored outside `Profile` keyed by profile id; imported `dns_defaults` (mode, primary/secondary v4/v6) are parsed into the profile (with legacy `dns` migration).
- **Tests**: `apps/android/app/src/test/java/network/upn/android/DnsConfigTest.java` (10 tests: IPv4/IPv6 syntax, auto/custom rules, unusable resolvers, precedence chain, IPv4-only interface with IPv6 note, invalid override rejection, JSON round-trip).
- **Not verified on device**: actual Android resolver behavior, Wi-Fi↔cellular transition, process termination, DNS timeout timing and IPv6 leak behavior require a physical device/emulator and were not executed in this environment.

## Files changed (high level)

- Go Core: `core/go/cmd/upnd/main.go` (+ new `main_test.go`), `core/go/internal/controller/controller.go` (+ test), `core/go/internal/ipc/{server.go,server_unix.go,server_windows.go,token.go,token_unix.go,token_windows.go,token_test.go}`, `core/go/internal/netpolicy/*` (new), `core/go/internal/servervpn/{raw_linux.go,raw_other.go,raw_tunnel_linux_test.go}`, `core/go/internal/sysproxy/{manager.go,manager_test.go,sysproxy_unix.go,sysproxy_windows.go}`, `core/go/internal/dns/{dns.go,dns_test.go}`, `core/go/transport/{transport.go,transport_test.go}`, `core/go/tunnel/tunnel.go`.
- Rust workspace: `apps/terminal/src/server_mgmt.rs` (auth token hash, tests), `apps/shared/src/ipc.rs` (socket path parity), workspace manifests/Cargo.lock (sha2 for terminal, libc for shared, authors), clippy fixes in `apps/shared/src/{models.rs,localization.rs}`, `apps/terminal/src/ui.rs`, `apps/desktop/src/{main.rs,tray.rs,ui/*.rs}`; workspace-wide `cargo fmt`.
- Android: `DnsConfig.java` (new), `DnsPrefs.java` (new), `Profile.java`, `ProfileImporter.java`, `TunnelState.java`, `UpnVpnService.java`, `MainActivity.java`, `res/layout/activity_main.xml`, `app/build.gradle`, `src/test/java/.../DnsConfigTest.java`.
- Server/supply chain: `server/installer/install.sh`, `server/service/upn-server.service` (`RuntimeDirectoryMode=0700`), `.github/workflows/release.yml`, `README.md`.
- Docs: `docs/BUG_AUDIT.md`, `docs/PERFORMANCE_BASELINE.md`, `docs/FIX_PLAN.md`, `docs/STABILIZATION_REPORT.md`.

## Tests executed

Environment: Amazon Linux 2023 sandbox, Go 1.23.4, Rust 1.101.0 (rustfmt/clippy components), JDK 17 (Amazon Corretto), Gradle 8.7, Android SDK Platform 34 / Build-Tools 34.0.0.

| Command | Result |
|---------|--------|
| `gofmt -l .` | no output |
| `go vet ./...` | pass |
| `go test -race ./... -count=1` | pass: `cmd/upnd`, `internal/config`, `internal/controller`, `internal/dns`, `internal/ipc`, `internal/netpolicy`, `internal/servervpn`, `internal/sysproxy`, `transport`; `internal/profile` & `tunnel` have no test files |
| `GOOS=windows go build ./...` / `GOOS=windows go vet ./...` | pass |
| `GOOS=linux GOARCH=arm64 go build ./...`, `GOOS=darwin go build ./...` | pass |
| `go test ./internal/netpolicy/ -run '^$' -bench . -benchmem -count=3` | ~93 ns/op, 0 B/op, 0 allocs/op |
| `cargo fmt --check` | pass (workspace formatted) |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | historical report claimed pass; not confirmed for the final behavior |
| `cargo test --workspace` | pass (upn-shared 2 tests, upn-terminal 3 tests, desktop 0 tests) |
| `gradle --no-daemon testDebugUnitTest assembleDebug assembleRelease` | BUILD SUCCESSFUL, 10/10 unit tests pass, `app-debug.apk` and `app-release-unsigned.apk` produced |
| `bash -n server/installer/install.sh` | pass |

Tests **not** executed (and therefore not claimed as passed): Windows registry/ACL integration tests, Android instrumentation/on-device tests, real network throughput/latency benchmarks, live release-asset installation on Ubuntu/Debian, GPG-signed manifest verification (no key present).

## Performance comparison

- No data-plane algorithm, buffer, copy, or concurrency structure was changed for UPN1; UPN2 adds one allocation-free policy/source check per client packet (benchmark 93.6 ns/op, 0 allocs; ~0.8 % of one core at 90k pps/1 Gbps).
- Connection setup adds one authenticated control handshake round trip after the existing TCP probe (on servers that support verification). Per-connection UPN1 adds the same DNS resolution the dialer already performed for hostnames; IP-literal targets add only an address parse.
- No measurable throughput/latency comparison is possible in this sandbox; real server/device benchmarking before/after deployment is still required (template in `docs/PERFORMANCE_BASELINE.md`).

## Remaining risks and required real-world testing

1. **Transport encryption (C-1, critical)**: implement TLS (and real QUIC/WebSocket or rename them) with a versioned handshake, certificate pinning in profiles, and migration-compatible listener. Remove or authenticate the UDP echo responder.
2. **Windows**: run the app on Windows 10/11: connect → crash/kill → verify proxy restored on next start; disconnect after the user changes proxy; verify named-pipe ACL blocks another local user; verify IPC token ACL.
3. **Android device**: DNS add/change/remove while connected, resolver timeout rollback, disconnect restoration, IPv4-only and IPv6-capable networks, Wi-Fi↔cellular, process kill, IPv6 leak check; verify `VpnService.Builder` accepts the IPv6 sink address on target OEMs.
4. **Existing server deployments / upgrade path**: redeploy `upnd` and `upn` from this branch. Records in `clients.json` created by older installers have no `auth_token_sha256` and remain client-ID-only until replaced — create a fresh enrollment with `sudo upn server add-client <name>` (which now stores the token hash), import the new profile, and revoke the old client. New desktop/Android clients still connect to old servers through the fallback paths but report the session as unverified (`session_verified=false`).
5. **Windows proxy transaction file** (`%LOCALAPPDATA%\UPN\sysproxy-transaction.json`) should be deleted by a normal disconnect; if an operator sees a stale file after manual registry edits it is safely discarded on next start without touching the registry.
6. **Behavior changes to be aware of**: TUN mode now returns a clear "not implemented in this build" error instead of a simulated Connected state; changing connection mode while connected is rejected; `active_transport` reports `upn1_tcp`; on Unix without `XDG_RUNTIME_DIR` the IPC socket/token live in `/tmp/upn-<uid>/`; piped `curl | sudo bash` installer execution is refused; the installer now requires a published `checksums.txt` for the release path.
7. **Release signing**: configure a signing key and publish `checksums.txt.sig`, then run installs with `UPN_RELEASE_GPG_KEY=<key-url-or-file>` to enable signature verification.
