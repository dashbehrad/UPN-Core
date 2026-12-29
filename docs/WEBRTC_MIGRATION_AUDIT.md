# WebRTC Migration Audit

> **Historical (Phase 0).** This audit describes `main` @ `b668b77` before the migration. Everything it lists as a legacy transport (WSS/TCP/TLS listeners, `wsconn`, `gorilla/websocket`, the v1 profile path, DPI transport controls) was removed in M8; see [WEBRTC_IMPLEMENTATION_PLAN.md](WEBRTC_IMPLEMENTATION_PLAN.md) §22 and [CHANGELOG.md](CHANGELOG.md) for the WebRTC-only state.

Scope: what the code at `main` @ `b668b77` (product version `1.0`, `core/go/cmd/upnd/main.go:46`) actually does, as a basis for replacing the transport layer with WebRTC. Every statement below is taken from the source tree; file paths are relative to the repository root and line numbers refer to `b668b77`.

Companion documents: [PERFORMANCE_BASELINE.md](PERFORMANCE_BASELINE.md) (measured numbers for the transports described here) and [WEBRTC_IMPLEMENTATION_PLAN.md](WEBRTC_IMPLEMENTATION_PLAN.md) (what replaces them).

## 1. Summary of what exists today

- There are exactly **two working transports**: a TLS WebSocket stream ("WSS", `gorilla/websocket`) and a raw TLS byte stream ("TCP/TLS"). Both are ordinary `net.Listen("tcp")` + `crypto/tls` on the server; both carry the same line-based UPN1/UPN2 protocol inside the TLS session.
- There is **no QUIC, no UDP listener, no relay, no KCP** anywhere in the current tree. The config struct still has `quic_port` and `relay_port` fields, but a configured `quic_port` is served as plain TCP/TLS under the label "primary" (`cmd/upnd/main.go:611-613`), and the `transport.KindQUIC` / `KindRelay` constants are unused.
- The desktop app works **only in System Proxy mode**. The TUN mode path in `core/go/tunnel/tunnel.go` always returns `ErrNotImplemented` (`tunnel.go:16-19`, `69-83`), and the controller still marks the state `Connected` after that call fails to produce any data path — see §4.
- The only real TUN data path in the product is **Android → UPN2 → `servervpn.RawServer`** (Linux TUN + NAT on the server).
- The client's "connect" step runs a **health check** (`VerifySession`: TLS + one authenticated UPN1 request with reserved target `-`) and a separate TCP reachability probe; neither sends user traffic.
- All server-side authentication is **a 48-character hex bearer token** compared (constant-time, as SHA-256) against `clients.json`. There is no public-key authentication on the wire; the Ed25519/pk fields in profiles are placeholders.
- Server identity is **TLS certificate pinning** (base64 SHA-256 of the SubjectPublicKeyInfo), not a signed profile.

## 2. Transports per platform

| Layer | Code | What it really does |
|---|---|---|
| Server listeners | `cmd/upnd/main.go:521-625` (`startServerListeners`, `listenTCP`) | Up to four TCP listeners, all `net.Listen("tcp")` + `tls.Server`: `ws_port` → label `ws_tls`, `allowRaw=false` (WebSocket only); `tcp_tls_port` → `tcp_tls`, raw allowed; `quic_port` → `primary`, raw allowed, **still TCP**; `relay_port` → `relay`, raw allowed, **still TCP**. |
| Connection admission | `cmd/upnd/main.go:815-870` (`handleAccepted`) | Handshake concurrency cap 64 (`maxHandshakeConcurrency`, 10 s wait), per-IP token bucket (`authAttemptsPerMinute = 20`, `authBurst = 20`), peeks first byte and requires `0x16` (TLS ClientHello), runs `tls.Server` with a 10 s deadline, then peeks `GET ` → WebSocket upgrade (`serveWebSocketUpgrade`, `main.go:872`), else if raw is allowed → `handleTunnelConn` (`main.go:315`). Non-WebSocket TLS on a `ws_tls` listener is rejected. |
| Go client dialers | `transport/ws.go` (`dialWSClient`, `dialTLSClient`), `transport/pool.go`, `transport/warmpool.go`, `transport/tune.go` | WSS: `wss://host:port/upn` wrapped in `internal/wsconn` (binary messages as a byte stream, zero-length message = FIN). TCP/TLS: raw TLS with `Control: mssControl`. Warm pool: one pre-connected socket, `maxAge` 10 s, refill every 2 s. Socket tuning: `NoDelay`, keepalive, 256 KiB rcv / 96 KiB snd buffers, MSS 1220. |
| Client transport selection | `transport/transport.go:49-58` (`SetTransportMode`), `internal/controller/controller.go` (modes `tcp`\|`wss`, default `wss`) | A single enum in the profile/UI. `SetTransport` is refused while connecting/connected (`controller.go:309-328`). |
| Desktop (Rust) | `apps/desktop/src/ui/settings.rs:99-117`, `apps/shared/src/ipc.rs:274`, `apps/shared/src/models.rs:23-26` | Only a TCP / "WSS (TLS)" toggle in Settings; it calls the IPC op `set_transport`. `apps/desktop/src/main.rs` is tray/UI only and never touches packets. |
| Terminal | `apps/terminal/src/server_mgmt.rs` | `upn server install` wizard and `add-client`. Writes `server.json` with defaults `ws_port 443`, `tcp_tls_port 8443`, `transports ["wss","tcp_tls"]` (`server_mgmt.rs:165-200`); creates a 24-byte hex token, stores its SHA-256 in `clients.json`, and emits a profile v1 with `server_pin` from the server's openssl SPKI and endpoints built from `ws_port`/`tcp_tls_port`/`quic_port` (`server_mgmt.rs:530-580`). |
| Android | `apps/android/.../UpnVpnService.java`, `TransportPrefs.java`, `WebSocketStream.java` | `TransportPrefs` = `tcp`\|`wss` (default `wss`). `runConnect` (`UpnVpnService.java:364-520`) opens a TCP socket, calls `VpnService.protect()` before and after connect (`1712-1737`), wraps it in TLS with an SPKI-pinned TrustManager, then either a WebSocket to `/upn` (`WebSocketStream.java:291`) or the raw TLS stream. It then speaks **UPN2**, not UPN1. |
| Server config surface | `core/go/internal/config/upn_config.go`, `protocol/configuration/v1.md` | `upn://v1/...` envelope: Argon2id (64 MiB, 3 passes, p=1) + XChaCha20-Poly1305. Payload has `allowed_transports`, `client_credentials{client_id, public_key, auth_token}`, `server_endpoints`, `server_pin`, `relay_endpoints`, `routing_policy`, `mtu`, `vpn_addresses`, `dns_defaults`. `public_key` is a `pk-<uuid>` placeholder and is never verified by the server. |

So the "transport" a user can pick is a choice between two framings of the same TCP+TLS+UPN1 stream. Nothing in the product uses UDP today.

## 3. UPN1 and UPN2: what is health-check only and what carries packets

### UPN1 (TCP proxy path) — `cmd/upnd/main.go:315-410`
- Wire format: one ASCII line `UPN1 <peer_id> <client_id> <target> [token]\n` (`transport/transport.go:69-76`), max 2048 bytes (`maxHeaderLineBytes`).
- Server checks `peer_id`, looks up `client_id` in `clients.json`, compares `SHA-256(token)` constant-time (`main.go:155-175`), rejects revoked clients (`clientRecord.Revoked`). Then policy check `netpolicy.ResolveAllowed` for the target, dials the target with a timeout, replies `OK\n`, and relays with two `io.Copy` loops wrapped in an `idleConn` with a 15-minute idle timeout (`main.go:384-415`).
- Reserved target `-`: returns `OK\n` **without dialing anything** (`main.go:344-350`). This is the only thing `VerifySession` (`transport/transport.go:443`) exercises: a fresh TCP+TLS connection, one authenticated request, one `OK`. It proves the server accepts the credential; it sends no user payload.

### UPN2 (raw tunnel path, used by Android) — `cmd/upnd/main.go:425-459`
- Wire format: `UPN2 <peer_id> <client_id> [token]\n` → reply `OK <vpn_ip> <mtu> <dns>\n`, then a stream of **2-byte big-endian length + IPv4 packet** frames (`internal/servervpn/raw_linux.go:410-455`).
- `RawServer.Handle` looks up/creates the client's tunnel address from a pool, checks the IPv4 source address of every packet against the client's lease and checks the destination against policy (`raw_linux.go:444-481`), then writes the packet to the TUN device. Return traffic is read from the TUN and written to the owning client's connection.

### What the client does on "Connect" (desktop, System Proxy mode)
`internal/controller/controller.go:356-470` (`performConnect`):
1. `ProbeEndpoint` — a plain TCP dial to the endpoint (`transport/transport.go:419-441`). Reachability only.
2. `proxy.SetTransportMode` / `SetUpstream` / `Start` — starts the local SOCKS5/HTTP proxy.
3. `VerifySession` — the UPN1 `-` health check above.
4. `sysproxy.Enable(proxyAddr)` — sets the Windows system proxy via WinINet registry transaction with backup/restore (`internal/sysproxy/manager.go`).
5. `dns.ApplyForSession` — applies DNS settings.
6. State `Connected`, `activeTransport` = `upn1_wss` or `upn1_tcp`.

Steps 1 and 3 are health checks; step 3 authenticates. **No user packet has moved yet**; the first user packet is whatever the browser sends after the system proxy is flipped.

### What the client does in TUN mode (desktop)
`performConnect` calls `c.tun.PrepareAndActivate(...)` and, if it returns without error, marks the state `Connected` with `activeTransport: "tun"`. But `tunnel/tunnel.go:16-19,69-83` always returns `ErrNotImplemented` ("TUN mode is not implemented in this build; use System Proxy mode"). `docs/BUG_AUDIT.md:97-98` confirms this. Consequences:
- The Windows desktop app has **no TUN data path at all**. The "Wintun preserved" statement in the earlier architecture proposal is incorrect for this tree.
- There is no Windows code path that can be tested end-to-end for the WebRTC `tun` channel until a Wintun-based TUN adapter exists; the WebRTC work has to include it (or use the System Proxy path with a `ctrl`-driven local proxy).

### What the client does on Android
`runConnect` (`UpnVpnService.java:364-520`): TCP connect → protect → TLS with SPKI pin → WSS or raw → UPN2 → parse `OK <ip> <mtu> <dns>` → `establishInterface` (`631-673`: `VpnService.Builder` with MTU default 1380 clamped 1280–1500, `addAddress(vpnIp,32)`, route `0.0.0.0/0` or split routes, an IPv6 sink address `fd00:7570:6e::2/128` + `::/0` route so IPv6 is dropped locally, `addDnsServer`, per-app allow/disallow, `establish()`) → `startIoThreads` (`758`) pumps TUN ↔ socket. `writeTunPacket` (`1442`) rejects IPv6 per packet. After the interface is up, `DataPathProbe.java` fetches public-IP endpoints (ipwho.is, ipv8.net, …) through the tunnel and classifies the path `CHECKING/VERIFIED/ACTIVE/FAILED` (`TunnelState`), with a traffic-based fallback (`rxBytes>0 && tunPacketsWritten>0` → ACTIVE). This probe exists because of the earlier "handshake only / no data" incident (see §11).

## 4. Session handling, identity and revocation

- **Credentials**: `clients.json` records `{client_id, auth_token_sha256, revoked}` (`main.go:76-80`). Tokens are 24 random bytes hex (48 chars) when created by the installer; `validAuthToken` accepts 48 hex chars (`main.go:94-107`). The store hot-reloads on mtime/size change (`main.go:109-154`), so adding or revoking a client takes effect without a restart.
- **Rate limiting**: per remote IP, 20 attempts/minute, burst 20 (`main.go:48-56`, `187-238`); measured in the baseline, the bench server started answering `rate limited connection from 127.0.0.1` after 20 connections in a minute.
- **Concurrency**: `max_peers` default 250; `tunnelRuntime.acquirePeer` / `releasePeer` (`main.go:240-270`).
- **Idle timeout**: 15 min per relay (`relayIdleTimeout`).
- **Peer identity**: `server_peer_id` is compared to the `peer` field of the UPN1/UPN2 line (`peerMatches`, `main.go:179`). It is an identifier, not a key: it is not signed and provides no authentication.
- **Server identity**: a persistent self-signed ECDSA P-256 certificate in `/etc/upn/certs/{fullchain,privkey}.pem` (or `tls_cert_path`/`tls_key_path`); the pin is `base64(SHA-256(SPKI))` written to `server.pin` (`main.go:635-789`, `transport/pin.go`). Clients use `InsecureSkipVerify` plus `VerifyConnection` comparing the SPKI pin and the certificate validity window (`transport/pin.go:44+`); there is no unpinned fallback (`ErrServerPinMissing`, `ErrServerPinMismatch`, `ErrHandshakeRejected`).
- **Profile**: `upn://v1/<base64url(JSON)>` encrypted with Argon2id + XChaCha20-Poly1305, AAD binds the format and nonce (`core/go/internal/config/upn_config.go`, `protocol/configuration/v1.md`, `apps/shared/src/cryptography.rs`, cross-language tests exist). The profile carries `server_pin`, `server_endpoints`, `relay_endpoints`, `client_credentials`, `routing_policy`, `mtu`. `server_pin` is the only server-authenticating value; `client_credentials.public_key` is not used by the server.
- **Where sessions live**: there is no session table. A "session" is either (a) an accepted TCP/TLS connection with a header line, or (b) a `RawServer` lease keyed by client_id (address from pool, `Reserve`/`Release`, `raw_linux.go:308-339`). `RawServer.AttachClient` and `InjectClientPacket` (`raw_linux.go:392-442`) exist but have **no callers** — they were written as hooks for a datagram transport and are the natural attach point for a WebRTC `tun` channel.

## 5. Server data plane (the part that stays)

`internal/servervpn` (Linux only; `raw_other.go` stubs on other OSes):
- `RawServer` opens TUN `upn-srv0` (`/dev/net/tun`, `TUNSETIFF`, `raw_linux.go:165-188`), gateway `base+1`, client pool `base+2 .. broadcast-1`, default subnet `10.88.0.0/24`, MTU default 1380.
- `configure()` runs `ip addr replace`, `ip link set mtu up`; `enableForwarding()` writes `/proc/sys/net/ipv4/ip_forward`; `setupNAT()` installs an `iptables -t nat -A POSTROUTING -j MASQUERADE` rule, falling back to `nft` table `upn_forward` (`raw_linux.go:203-274`).
- In-tunnel DNS: UDP :53 to the gateway is intercepted by a DNS proxy that resolves via UDP → TCP → DoH fallback, max 64 in-flight queries, 3 s / 4 s timeouts (`internal/servervpn/dns_proxy_linux.go:130+`).
- Egress: ordinary TCP from `upnd` to the destination, filtered by `internal/netpolicy` (`ResolveAllowed`). This is the "server egress TCP" that the brief says to keep.

## 6. Local proxy (client side, the part that stays)

`transport/transport.go` (`LocalProxy`):
- Listens on loopback, `SetUpstream` / `Start` / `Stop` (`64-72`, `150`, `173`), `dialUpstream` (`115+`).
- SOCKS5 CONNECT (`233-300`), HTTP `CONNECT` and plain HTTP absolute-URI requests for Windows system proxy (`302-392`).
- For each accepted local connection it dials a **new** upstream tunnel connection and sends one UPN1 header with the requested target, then `relay` (`401-417`).

Defect found during baseline work: `relay` copies both directions but does not half-close (`CloseWrite`) or close the client connection when the upstream side finishes; a client that waits for EOF on a response without `Content-Length` hangs until the server's 15-minute idle timeout. The bench had to read exactly `Content-Length` bytes to avoid this. It is a pre-existing bug in the shared path, and the WebRTC stream channel must preserve half-close explicitly (the `s-N` streams in the plan carry `CLOSE`/`RESET` frames for this reason).

## 7. Go ↔ Rust IPC

- Transport: NDJSON over a Windows named pipe `\\.\pipe\upn-core-v1` or Unix socket `/run/upn/upnd.sock` (`$XDG_RUNTIME_DIR`), 1 MiB max message; every request carries a 256-bit hex bearer token from a 0600 token file (`internal/ipc/token.go`, `protocol/ipc/v1.md`).
- Ops (`internal/ipc/server.go`): `get_status`, `connect`, `disconnect`, `cancel_connect`, `list_profiles`, `import_profile`, `remove_profile`, `select_profile`, `get_metrics`, `set_dns`, `get_dns`, `set_mode`, `set_transport`, `set_dpi_vector`, `set_split`, `get_mode`, `run_diagnostics`, `get_core_version`, `subscribe_events`.
- Rust side: `apps/shared/src/ipc.rs` (client, `set_transport` at line 274), `apps/shared/src/models.rs` (`TransportMode`, lines 23-26), `apps/desktop/src/ui/settings.rs` (TCP / "WSS (TLS)" toggle), `apps/terminal/src/server_mgmt.rs` (installer).
- The IPC surface is transport-agnostic already; `set_transport` is the one op whose vocabulary (`tcp`|`wss`) has to change. Plan: keep the op name, accept `webrtc` (and keep `wss`/`tcp` parsing only for old profiles, mapped to `webrtc` or rejected with a clear error — see the plan's compatibility section).

## 8. DPI / obfuscation code today

`internal/dpi` + `transport/dpi_oob.go`: vectors that mutate the **first TLS ClientHello** — TCP urgent-data byte before the ClientHello (`OOBFirst`), record reframing (`triple`, `fibonacci`, `micro-fragments`), SNI split points (`mid_host`, `sni_tag`, `sni_len`, `cipher_pivot`), record-version alternation (`0x0303`/`0x0304`), and pacing (`FragDelayMs`). Names: `auto`, `off`, `sni-oob`, `sni-tag-oob`, `cipher-oob`, `double-oob`, `triple-records`, `fibonacci-records`, `micro-fragments`, `preamble-burst` (`internal/dpi/dpi.go:41-96`). All of this operates on the client's TCP socket and is tied to the TLS+TCP transport; it has no meaning over UDP/DTLS and is part of what gets removed (the WebRTC plan replaces it with a covert-dtls evaluation milestone).

## 9. Legacy code: remove, replace, keep

**Remove (transport layer that exists only to carry UPN1/UPN2 over TCP):**

| Item | Location |
|---|---|
| WebSocket byte-stream adapter and its dependency | `core/go/internal/wsconn/`, `github.com/gorilla/websocket` in `core/go/go.mod` |
| WSS/TLS client dialers, warm pool, socket tuning, pinning | `core/go/transport/ws.go`, `pool.go`, `warmpool.go`, `tune.go`, `pin.go` (replaced by DTLS fingerprint + Ed25519 profile signature) |
| TCP DPI vectors | `core/go/internal/dpi/`, `core/go/transport/dpi_oob.go`, IPC op `set_dpi_vector` and its UI |
| Server TCP/TLS listeners and admission for them | `cmd/upnd/main.go:521-890` (`startServerListeners`, `listenTCP`, `serveTunnelListener`, `handleAccepted`, `serveWebSocketUpgrade`, `serverTLSConfig`, `generateSelfSigned`, `writeServerPin`), `transport/pin.go` server-side pin writer |
| UPN1 and UPN2 line handshakes over TCP | `cmd/upnd/main.go:315-465` (`handleTunnelConn`, `handleRawTunnelConn`, `authorize`, `idleConn`) and `transport/transport.go:69-76`, `443+` (`VerifySession` rewritten) |
| Config fields with no implementation | `quic_port`, `relay_port` in `serverFileConfig` (`main.go:58-75`), `server_mgmt.rs:171-174,384-387,536`, `relay_endpoints`/`allowed_transports` in profile v1 |
| Desktop/terminal/Android transport pickers | `apps/desktop/src/ui/settings.rs:99-117`, `apps/shared/src/models.rs` `TransportMode`, `TransportPrefs.java`, `WebSocketStream.java` |

**Keep unchanged:**
- `core/go/transport/transport.go` LocalProxy: SOCKS5, HTTP CONNECT, plain-HTTP absolute-URI handling, `relay` (with the half-close fix), `ProbeEndpoint` semantics (rewritten over WebRTC).
- Server egress: `netpolicy` + the dialer in `handleTunnelConn`; the per-connection "resolve, check, dial" rule moves into the new stream handler.
- `core/go/internal/servervpn`: `RawServer` TUN, pool, NAT, forwarding, DNS proxy, `AttachClient`/`InjectClientPacket` hooks.
- `core/go/internal/ipc`, `internal/sysproxy`, `internal/dns`, `internal/splittunnel`, `internal/config` (envelope crypto is reused for `upn://v2`), `internal/profile`.
- Android `VpnService` structure, split-tunnel, DNS prefs, `DataPathProbe`, `TunnelState`.
- Server installer, systemd unit (`DeviceAllow=/dev/net/tun`, `Restart=on-failure`), packaging.

**Replace in place (same file, new body):** `internal/controller/controller.go` connect sequence and state list; `transport/transport.go` `VerifySession`; `cmd/upnd/main.go` listener setup; `apps/terminal/src/server_mgmt.rs` profile generation (emits `upn://v2`); Android `runConnect` (WebRTC session instead of TLS socket).

## 10. Where the "no data after connect" bug can live: root-cause investigation plan

The incident notes for Android (`/workspace/upn-android-dns-fix-notes.md`, not in the repo) describe a "Handshake only / data path not verified" state that was eventually attributed to a single-IP probe endpoint, an ISP DNS hijack (10.10.34.36) and a fragile in-tunnel DNS path. The current code has since added `DataPathProbe`, the in-tunnel DNS proxy on 10.88.0.1 and a traffic-based fallback. That fixes the *detection*, not necessarily the *path*: the same failure would still be reported as "connects but no data" on Windows (System Proxy) and on Android whenever any one hop drops packets. The WebRTC migration replaces the transport, so any shared-path bug must be located **before** the switch, otherwise it will be blamed on WebRTC.

### 10.1 Hypotheses to separate
1. **Client-side capture**: TUN interface up but no route/DNS, or the proxy is not being used by the app (Windows: system proxy not applied to the app; Android: app not in the allowed list / split tunnel excluded it).
2. **Client→server path**: packets written to TUN/socket but never reach `upnd` (Android `protect()` missing on a socket, routing loop, MTU too large → silent drop, IPv6 leak dropped locally and app only tried IPv6).
3. **Server ingress**: frame received but rejected by source-address check, policy (`netpolicy`) or the DNS proxy; or dropped because the client lease is stale after a reconnect.
4. **Server egress**: NAT/forwarding missing (`ip_forward=0`, MASQUERADE rule absent after a firewall reload), or target unreachable from the server.
5. **Return path**: reply arrives on the server TUN but is written to the wrong client (lease reuse), or is dropped by `acceptsClientPacket`/policy on the way back.
6. **Client return**: reply reaches the client socket but is not written to TUN, or `relay`/pump is blocked (e.g. the missing half-close in §6).

### 10.2 Instrumentation (counters at every hop, exposed via `get_metrics`)
| Hop | Counter | Where |
|---|---|---|
| Client TUN read | `tun_rx_packets`, `tun_rx_bytes`, `tun_rx_dropped_ipv6`, `tun_rx_dropped_noroute` | Android `startIoThreads`/`readTunPacket`; Windows Wintun reader (to be built) |
| Client transport send | `tx_frames`, `tx_bytes`, `tx_errors`, `tx_queue_depth`, `tx_dropped_backpressure` | New WebRTC `tun` channel writer (today: `writeTunPacket` socket write) |
| Server transport receive | `rx_frames`, `rx_bytes`, `rx_auth_fail`, `rx_src_mismatch`, `rx_policy_deny` | `RawServer.Handle` / `acceptsClientPacket` (`raw_linux.go:444-481`) |
| Server TUN write | `srv_tun_written`, `srv_tun_write_err` | `RawServer.Handle` write to `upn-srv0` |
| Server NAT/egress | `nat_forwarded`, `nat_miss` (conntrack/rule counters via `iptables -t nat -L -v -n` / `nft list table ip upn_forward`), `ip_forward` value | server diagnostics op |
| Server TUN read (return) | `srv_tun_read`, `srv_route_no_client`, `srv_tx_frames` | RawServer read loop |
| Client receive | `rx_frames`, `rx_bytes`, `tun_tx_packets`, `tun_tx_bytes`, `rx_unmatched_flow` | Android pump / WebRTC channel reader |
| End-to-end probe | `probe_attempts`, `probe_ok`, `probe_fail{stage}` | `DataPathProbe` / `transport/diag.go` `EgressIP` |

The counters must be **monotonic since connect**, reset on each connect, and reported in one `get_metrics` snapshot together with the session id, so a single dump tells which hop is zero.

### 10.3 Procedure
1. Reproduce with a deterministic probe: a small HTTP GET to `http://<server-egress-ip-check>/` (or a controlled echo target on the server host) issued through the tunnel, not a public IP service — removes DNS and third-party availability from the experiment.
2. Take one metrics snapshot **before** the probe, one **after**. Walk the table top-down and stop at the first zero:
   - `tun_rx_packets == 0` → client capture problem (hypothesis 1).
   - `tun_rx > 0, tx_frames == 0` → client pump/transport write problem; check `tx_errors`/`tx_queue_depth` (hypothesis 2).
   - `tx_frames > 0, srv rx_frames == 0` → network path / MTU / auth (hypothesis 2).
   - `rx_frames > 0, srv_tun_written == 0` → server ingress reject; look at `rx_src_mismatch` / `rx_policy_deny` (hypothesis 3).
   - `srv_tun_written > 0, nat_forwarded == 0` → server NAT/forwarding (hypothesis 4).
   - `nat_forwarded > 0, srv_tun_read == 0` → return routing on server (hypothesis 4/5).
   - `srv_tx_frames > 0, client rx_frames == 0` → return path/lease (hypothesis 5).
   - `client rx_frames > 0, tun_tx_packets == 0` → client write-back (hypothesis 6).
3. Repeat the same walk on Windows (System Proxy: `proxy accepted`, `upstream dialed`, `UPN1 OK received`, `bytes relayed client→upstream`, `bytes upstream→client`) and on Android (UPN2 path) so the result is per-platform, and record it in the baseline doc.
4. Only after the table is clean should the transport be swapped. The WebRTC `tun` channel is designed to expose the same counters (`tx_frames`, `rx_frames`, `tx_dropped_backpressure`, `auth_fail`), so the same walk applies to the new path; a failure after migration can then be attributed to a specific hop rather than to "WebRTC".

### 10.4 What the code already shows
- The desktop **cannot** pass this test in TUN mode today: `ErrNotImplemented` means `tun_rx_packets` would be zero by construction. Any Windows "no data" report in TUN mode is explained by §4, not by the network.
- In System Proxy mode on the desktop, the `relay` half-close bug (§6) is a plausible cause of "page loads then hangs" reports; it should be fixed and covered by a test before migration.
- On Android the probe path is multi-endpoint and the DNS path goes through 10.88.0.1; a failure now would most likely be at hop 2 (protect/MTU) or hop 4 (NAT), which the counters above separate.

## 11. Facts that constrain the WebRTC design

- **Nothing to keep on the wire**: UPN1's `-` target, the UPN2 framing and the TLS pinning are all transport-specific and are replaced. The only protocol semantics worth carrying over are: per-client token auth, per-target policy check, per-client address lease, idle timeout, max peers, rate limit.
- **The token is the credential**; the server already hot-reloads `clients.json`, so revocation can be made immediate for new sessions (and by session lookup for live ones).
- **`RawServer` is transport-agnostic** apart from the 2-byte length framing in `Handle`; `AttachClient`/`InjectClientPacket` are the intended seam and have no callers.
- **Android is the only client with a real TUN path**, and its MTU is 1380 clamped to 1280–1500. A WebRTC `tun` channel at MTU 1100–1150 needs that clamp lowered on Android.
- **Windows TUN does not exist**; the migration plan must include it or explicitly keep the System Proxy mode as the Windows path.
- **The profile format is versioned** (`upn://v1/`); the plan introduces `upn://v2/` without changing the product version string `1.0`.

## 12. Open unknowns (not resolvable from this tree)
- Behaviour of the current transport on real lossy/long-haul links (only loopback numbers exist; see baseline).
- Whether Iranian DPI blocks DTLS/STUN to a non-443 port today; only a field test can answer that, which is why the covert-dtls milestone is a plan item, not a claim.
- CPU/RAM/battery cost of the existing transports on the user's machines (not measured here).
