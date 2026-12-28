# Historical plan — superseded by the 1.0.1 implementation; deferred items below describe the state when this plan was written, not current product behavior.

# Prioritized Fix Plan

Order chosen to protect the working connection first, then close high-severity holes, then implement mandatory Android DNS.

## P0 — Security of the existing server data path (no wire breaking for existing clients/servers)
1. **H-1 Client authentication binding** — store `auth_token_sha256` at enrollment, require matching token when present, constant-time compare, optional token fields with legacy fallback, `-` verification sentinel, `VerifySession` in Go client, token send + legacy retry in Android. Regression tests in `cmd/upnd`, `transport`, `controller`, `server_mgmt`.
2. **H-2 UPN1 egress policy** — `netpolicy` package, resolve-and-dial to block DNS rebinding, private/metadata deny by default, config allowlist, unit + handshake tests.
3. **H-3 UPN2 source/destination validation** — reject spoofed source and private destinations before TUN write; tests.

## P1 — Reliability/security of local privilege and system integration
4. **H-4 Transactional Windows system proxy** — capture full snapshot, durable write-ahead transaction, recovery at startup, never overwrite newer user settings, rollback on apply failure, tests with fake backend, cross-compile Windows.
5. **H-5 IPC hardening** — token validation/rotation/permissions, Windows ACL for token + named pipe, per-user socket path, live-socket protection, auth/connection limits, matching Rust path, tests.
6. **H-6 Installer verification** — refuse piped execution, self-verification, release `checksums.txt` verification before system mutation, atomic install + rollback, publish installer/service/checksums from workflow, README update.

## P2 — State correctness and honest reporting
7. **M-1 Controller state machine** — generation-guarded connect attempts, cancel→Disconnected, wait-for-attempt on disconnect, authenticated session verification, truthful `active_transport`, tests.
8. **M-2 TUN honesty** — remove simulated Connected state; reject TUN mode and connected mode switches explicitly.
9. **M-3 DNS validation** — Go + Android resolver validation and tests.

## P3 — Mandatory Android DNS feature (section 9.5)
10. **M-4** `DnsConfig` (validation, IPv4/IPv6, precedence), `DnsPrefs` (app defaults, profile overrides, transaction), UI section in Settings (auto/custom, primary/secondary v4/v6, add/remove secondary, save, restore defaults, active DNS display, errors), VPN interface integration via `VpnService.Builder.addDnsServer` + `::/0` leak sink, live update with re-established interface + real DNS verification + rollback, disconnect/process-death cleanup, JVM unit tests, Android build verification.

## P4 — Code quality gates
11. **L-1/L-2** Rust workspace formatting + clippy `-D warnings` fixes; Go formatting.

## Deliberately deferred (documented in BUG_AUDIT.md)
- Transport encryption / real QUIC-TLS-WebSocket stack (C-1) and UDP echo listener (C-7): wire-breaking migration, separate design.
- Real desktop TUN data plane (C-2).
- Go Core per-profile DNS storage (C-3).
- Release signing key provisioning (C-6); hook exists.
- On-device/physical verification items (Windows, Android, real-network benchmarks).
