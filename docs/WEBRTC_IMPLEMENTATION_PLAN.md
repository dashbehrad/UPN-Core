# WebRTC Implementation Plan

Phase 0 output: the design and the file-by-file plan for replacing UPN-Core's TCP/TLS transports with a WebRTC data-channel transport. No WebRTC code is implemented in this phase; nothing here changes the product version (`1.0`, `core/go/cmd/upnd/main.go:46`). Read with [WEBRTC_MIGRATION_AUDIT.md](WEBRTC_MIGRATION_AUDIT.md) (what exists today) and [PERFORMANCE_BASELINE.md](PERFORMANCE_BASELINE.md) (the numbers the new path must be compared with).

This revision folds in the review at `/workspace/Claude-WebRTC-Review.md`; where it and the earlier architecture proposal (`/workspace/UPN-WebRTC-Architecture-fa.md`) disagree, this document follows the review: **no custom UDP signaling**, **WebRTC Direct-style session setup**, **unreliable/unordered `tun` channel**, **no hidden TCP fallback**.

## 1. Decision and scope

- The product becomes **WebRTC-only**: one transport, one protocol. There is no TCP/TLS fallback, hidden or otherwise. The legacy WSS and TCP/TLS paths are removed at the end of the migration, not kept as a silent second option.
- **Risk accepted (stated once):** WebRTC-only means a single transport on a single UDP port. If that port/protocol is blocked by a network's firewall or DPI, the client cannot connect at all until the user imports a new profile (with another port/endpoint) out of band. The reviewer recommends a visible, user-choosable TCP 443 fallback; the owner's decision is not to build one now. To keep that door open without rework, everything above the transport sits behind a `Transport` interface (§3) so a future fallback is a new implementation of that interface, not a change to the controller, the proxy or Android. This is the only place the fallback is mentioned as an option.
- Out of scope for the migration: changing the `upn://` envelope crypto (Argon2id + XChaCha20-Poly1305 stays), changing the local proxy semantics, changing server egress policy, changing the installer's job (it now emits `upn://v2`).
- In scope and currently missing: a **Windows TUN data path** (audit §4 — `core/go/tunnel/tunnel.go` returns `ErrNotImplemented`). Windows today only works in System Proxy mode; the plan builds the Windows TUN path on top of the new `tun` channel, and keeps System Proxy mode as the always-available path.

## 2. Architecture

```
 Desktop / terminal (Rust UI)                       Android (Java, gomobile core)
        │ IPC (NDJSON, unchanged)                          │ JNI / gomobile
        ▼                                                   ▼
 ┌───────────────────────────── core/go ─────────────────────────────────────┐
 │  controller ──► Transport (interface)  ──► internal/webrtc.Session        │
 │      │                │                        │  ctrl (reliable, ordered) │
 │      │                │                        │  tun  (unreliable, unord.)│
 │  LocalProxy ◄─────────┘  (SOCKS5 / HTTP)       │  dns  (reliable, ordered) │
 │  (unchanged)                                    │  s-N  (reliable, ordered) │
 │                                                 ▼                           │
 │                                          pion/webrtc/v4                   │
 └─────────────────────────────────────────────────────────────────────────────┘
        UDP4, one port (default 3478, per-server) — DTLS-SRTP — SCTP
                              │
 ┌────────────────────────────▼──── upnd (server) ─────────────────────────────┐
 │  webrtc.Listener (UDP socket + ufrag demux)                                 │
 │    ├─ unknown ufrag → validate short-lived credential → create PeerConnection│
 │    ├─ ctrl AUTH (bound to both DTLS fingerprints) → session                 │
 │    ├─ tun  ──► servervpn.RawServer (AttachClient / InjectClientPacket)     │
 │    ├─ dns  ──► resolver (UDP→TCP→DoH)                                       │
 │    └─ s-N  ──► netpolicy check → TCP dial → relay                           │
 └──────────────────────────────────────────────────────────────────────────────┘
```

### 2.1 The transport interface (keeps a future fallback cheap)

`core/go/internal/transportiface` (new, no dependencies on pion):

```go
type Transport interface {
    // Name is "webrtc" today; a future fallback would be another value.
    Name() string
    // Connect establishes a session and returns once the data plane is usable
    // (ctrl authenticated, tun channel open). It is cancellable.
    Connect(ctx context.Context, cfg SessionConfig) (Session, error)
}

type Session interface {
    // Tun returns the unreliable/unordered packet channel (client side).
    Tun() PacketChannel
    // OpenStream opens one reliable ordered stream to target ("host:port").
    OpenStream(ctx context.Context, target string) (Stream, error)
    // Resolve sends a DNS query over the dns channel.
    Resolve(ctx context.Context, name string, qtype uint16) ([]net.IP, error)
    // Stats returns the per-hop counters of audit §10.
    Stats() Stats
    // Close tears the session down; Resume is used after a network change.
    Close() error
}
```

The controller and LocalProxy only see this interface. The WebRTC implementation lives in `internal/webrtc`; a fallback would be `internal/fallback` implementing the same two interfaces.

## 3. Session setup: WebRTC Direct style, no custom signaling

The earlier proposal had a custom UDP signaling protocol (HELLO/ANSWER/SESSION_UPDATE, fragmented SDP, HKDF signal key). It is **removed from the design**. There is no signaling message, no SDP exchange over the wire, and no fragmentation layer. Instead the session is bootstrapped the way libp2p's WebRTC Direct does it, adapted so that the credential is per-client and time-bounded.

### 3.1 What the profile carries (`upn://v2`)

Payload (canonical JSON, inside the same Argon2id + XChaCha20-Poly1305 envelope; AAD prefix becomes `upn-config-v2|argon2id|...`):

| Field | Meaning |
|---|---|
| `protocol_version` | `"2"` (envelope/profile format; the product version string stays `1.0`) |
| `profile_id`, `profile_name`, `issued_at`, `expires_at` | as in v1 |
| `server_endpoints[]` | `{ "transport": "webrtc-direct", "address": "203.0.113.7", "port": 3478, "dtls_fingerprint": "sha-256:AB:CD:…" }` — one or more; the address is an IP literal, no DNS |
| `server_identity_ed25519` | hex Ed25519 public key of the server (§3.3) |
| `client_credentials` | `{ "client_id": "…", "auth_token": "<48 hex>" }` — the token stays the shared secret; `public_key` from v1 is dropped |
| `mtu` | `1100`–`1150` (default 1100, see §6) |
| `routing_policy`, `dns_defaults`, `vpn_addresses` | as in v1; `relay_endpoints` and `allowed_transports` are dropped |
| `signature` | Ed25519 signature over the canonical payload without `signature` (hex) |

The `dtls_fingerprint` is the pin: the client puts it in the remote description it synthesizes, so pion's own DTLS fingerprint verification fails the handshake if the server presents any other certificate. This replaces the TLS SPKI pin (`transport/pin.go`) with the same security property.

### 3.2 Credentials derived from the token (the only thing in the ICE ufrag)

The client never sends the token. Both sides can compute four ICE values from the token and the current time window, so **no credential is transmitted before the server has validated it**:

```
K      = SHA-256("upn-cred-v2|" || auth_token_hex)              # 32 bytes, server stores K per client
W      = 60 s                                                   # window length
win    = floor(unix_time / W)
prf(t) = HMAC-SHA256(K, "upn-cred-v2|" || t)[0:12]              # 96 bits, hex → 24 chars
srv_ufrag = "upn" + hex(prf("s-ufrag|" || win))                  # 27 chars, ice-char set
srv_pwd   = hex(prf("s-pwd|"   || win) || prf("s-pwd2|" || win)) # 48 chars
cli_ufrag = "upn" + hex(prf("c-ufrag|" || win))
cli_pwd   = hex(prf("c-pwd|"   || win) || prf("c-pwd2|" || win))
```

- `clients.json` gains `"credential_key": "<hex of K>"` alongside `auth_token_sha256`. The installer derives K when it creates the client (it already has the token); K cannot be turned back into the token. Records without `credential_key` are v1 clients and simply cannot open WebRTC sessions.
- The client puts **`srv_ufrag`/`srv_pwd` as the remote ICE credentials** in the SDP it synthesizes, and `cli_ufrag`/`cli_pwd` as its local ones. The first STUN Binding request therefore arrives with `USERNAME = "upn<hex>:upn<hex>"` (server ufrag : client ufrag), and the server reads both from that single attribute.
- The server accepts windows `win` and `win-1` (tolerates ±60 s of clock skew; a credential is valid for at most 120 s).

### 3.3 Server identity: Ed25519 + pinned DTLS certificate

- The installer generates a long-term Ed25519 key (`/etc/upn/certs/identity_ed25519.key`, mode 0600) and signs the profile payload with it. Clients can verify the profile's signature and pin the public key on first import (the same way the v1 pin is remembered), so a tampered profile or a different server is rejected before any network traffic.
- The server's DTLS certificate is a **persistent** certificate (ECDSA P-256, generated once at install and stored next to the identity key). pion accepts a caller-supplied certificate: `webrtc.NewCertificate(key, tpl)` with `Configuration.Certificates`. Its `sha-256` fingerprint is what the profile pins as `dtls_fingerprint`. The Ed25519 identity is what signs the profile; the DTLS certificate is what authenticates the handshake. Rotation: a profile may carry two fingerprints (current + next) during a rotation window; the server accepts either.

### 3.4 Flow, step by step

1. **Client builds the session locally.** From the profile it writes a remote SDP for the server (`m=application 9 UDP/DTLS/SCTP webrtc-datachannel`, `c=IN IP4 <address>`, `a=ice-ufrag:<srv_ufrag>`, `a=ice-pwd:<srv_pwd>`, `a=fingerprint:sha-256 <dtls_fingerprint>`, `a=setup:passive`, `a=mid:0`, `a=sctp-port:5000`), with local ICE credentials `cli_ufrag`/`cli_pwd` and the client's own DTLS certificate. No packet is sent yet.
2. **Client starts ICE.** pion sends STUN Binding requests to `<address>:<port>` with `USERNAME = "<srv_ufrag>:<cli_ufrag>"`. This is the first packet on the wire.
3. **Server sees an unknown ufrag.** Its UDP listener (`webrtc.Listener`, §4.1) parses the STUN header, reads `USERNAME`, takes the first part as `srv_ufrag`, and looks it up against the active clients' K for `win` and `win-1` (a map from ufrag to client record, rebuilt when `clients.json` reloads, size ≤ `max_peers`). No match, revoked, or rate-limited → drop the packet silently. Match → the server now knows the client record, K, and can derive `srv_pwd`, `cli_ufrag`, `cli_pwd` for that window.
4. **Server creates the PeerConnection on that first STUN.** It builds the *client's* remote description synthetically: `a=ice-ufrag:<cli_ufrag>`, `a=ice-pwd:<cli_pwd>`, `a=setup:active`, a placeholder fingerprint, `m=application …`, then `SetRemoteDescription` (the server has `DisableCertificateFingerprintVerification(true)` for exactly this step, compensated in step 6), `CreateAnswer` with `SetICECredentials(srv_ufrag, srv_pwd)` and the server's real certificate, `SetLocalDescription`. The answer is never sent anywhere; the STUN response carries the server's `MESSAGE-INTEGRITY` keyed by `srv_pwd`, which the client already knows, so the client's ICE checks succeed and its candidate pairs become valid. The first STUN packet may be dropped while the PeerConnection starts gathering; the client's retransmit (pion retries at ~500 ms, then backing off) is then dispatched normally. A buffered replay of the first packet is an optimisation, not a requirement.
5. **DTLS, then SCTP.** DTLS runs with the pinned server certificate (client verifies against `dtls_fingerprint`) and the server's certificate for the client (not yet verified by fingerprint — see next). SCTP association comes up; the client opens the `ctrl` channel in-band (`CreateDataChannel("ctrl")`, ordered, reliable) and sends `AUTH`.
6. **Final authentication on `ctrl`, bound to both DTLS fingerprints.**

   ```
   C→S  AUTH { v:2, client_id, session_id, cli_fp, srv_fp, ts, mac }
        cli_fp  = sha-256 fingerprint of the certificate the client presented
        srv_fp  = sha-256 fingerprint of the certificate the server presented (as seen by the client)
        mac     = HMAC-SHA256(K, "upn-auth-v2|" || client_id || session_id || cli_fp || srv_fp || ts)
   S→C  AUTH_OK { session_id, vpn_ip, mtu, dns, session_token, lease_ttl }
   S→C  AUTH_ERR { code }   (then close)
   ```

   The server checks, in order: `client_id` matches the record the ufrag was resolved to; `ts` within 60 s; `srv_fp` equals the fingerprint of its own DTLS certificate for this PeerConnection; `cli_fp` equals `pc.SCTP().Transport().GetRemoteCertificate()`'s fingerprint; `mac` valid for `K`; the client record is not revoked. Only then does it create the session and attach the client to `RawServer`. **No `tun` packet and no `s-N` OPEN is accepted before `AUTH_OK`**; the listener closes any PeerConnection that has not authenticated within 10 s.
7. **Data plane.** Client creates `tun` (unreliable/unordered) and uses `dns`/`s-N` on demand. The server's `tun` handler is attached to `RawServer` via `AttachClient`; nothing else changes on the server's data path.

Why this is safe without SDP from the client: the only thing the server "guesses" in step 4 is the client's DTLS fingerprint, and the server does not trust it — it reads the real certificate from the finished DTLS handshake and requires the client to prove knowledge of K over `ctrl` *including both fingerprints*. An attacker replaying a captured STUN request can make the server allocate a PeerConnection (bounded by the per-IP rate limit and the global session cap), but cannot complete `AUTH` because it lacks K, and gets nothing forwarded.

### 3.5 How the server validates the ufrag, and how revocation works

- **Validation** is stateless per packet: ufrag → `(client_id, win)` via the precomputed map for the current and previous window. The map is rebuilt from the hot-reloaded `clients.json` (`cmd/upnd/main.go:109-154` keeps the same mtime/size reload). Revoked records are excluded from the map.
- **Revocation is immediate for new sessions**: removing the record or setting `"revoked": true` removes its ufrags from the map on the next reload; new STUN with that ufrag is dropped. **Live sessions** are closed by the same reload: the session manager keeps `client_id → []*session` and calls `Close()` on all sessions of a client whose record disappeared or became revoked. (The legacy path needed a 15-minute idle timeout to notice; the new path does not.)
- **Expiry**: `expires_at` in the profile is checked at `AUTH`; a profile past `expires_at` is refused with `AUTH_ERR{code:"expired"}`. The credential window bounds replay, the profile bounds the client's lifetime.
- **Rate limits**: the existing per-IP token bucket (`authAttemptsPerMinute = 20`, `authBurst = 20`) is kept but applied to *session creations* (not to STUN packets), so a replayed or fuzzed ufrag cannot allocate unbounded PeerConnections; a global cap of `max_peers` concurrent PeerConnections and `maxHandshakeConcurrency` (64) in-progress creations applies as today.

### 3.6 Client DTLS fingerprint binding

The client pins the server's certificate through the profile (`dtls_fingerprint` in the synthesized remote SDP), so a man-in-the-middle with a different certificate fails the DTLS handshake before `ctrl` exists. The client's own certificate is ephemeral per PeerConnection and is not known to the server in advance; it is bound to the session by `cli_fp` in `AUTH` and compared to the certificate the server actually saw. This is why the server can keep `DisableCertificateFingerprintVerification(true)` for the synthetic remote description without weakening the session: the fingerprint check is moved from "SDP says so" to "the authenticated client proves which certificate it holds".

### 3.7 What was deliberately left out (and why it is simple)

No `HELLO`, no `ANSWER`, no `SESSION_UPDATE`, no SDP fragmentation, no HKDF signal key, no separate signaling port, no STUN/TURN server, no `ice_servers` list. The whole bootstrap is: derive four ICE values → one STUN exchange → DTLS → one `AUTH` message. Everything is testable with a loopback UDP pair in a unit test.

## 4. Server side

### 4.1 `webrtc.Listener` — one UDP socket, ufrag demux

`core/go/internal/webrtc/listener.go`:

- Owns one `net.UDPConn` bound to `<server_ip>:<port>` (IPv4 only, `udp4`), default port 3478 (per-server, chosen at install, never 443 by default; 8443/2053 allowed as alternates if 3478 is blocked).
- Reads datagrams in a loop. A STUN message (`stun.IsMessage`) is handled by the credential path of §3.4; anything else from an unknown source is dropped (no SDP datagrams, no signaling).
- A `sessionMux` type implements `ice.UDPMux` (`GetConn(ufrag)`, `GetConnForURL`, `RemoveConnByUfrag`, `Close`) backed by `ice.NewUDPMuxDefault(ice.UDPMuxParams{UDPConn: conn})`; the listener registers the ufrag with the mux as soon as the PeerConnection for it starts gathering, then lets the mux dispatch subsequent packets. This is the same pattern libp2p uses and is the part most likely to need a spike test (§9, M1).
- The listener exposes `Counters()` (packets, unknown ufrag, rate limited, sessions created, auth ok/fail).

### 4.2 Session manager

`core/go/internal/webrtc/session.go`:

```go
type Session struct {
    ID          string
    ClientID    string
    PC          *webrtc.PeerConnection
    Ctrl        *datachannel.DataChannel
    Tun         *datachannel.DataChannel
    Lease       [4]byte
    Token       [16]byte   // session_token for IP resume
    State       atomic.Int32
    Counters    Counters
    createdAt   time.Time
    lastAuth    time.Time
}
```

- `Manager` holds `byUfrag map[string]*Session`, `byToken map[[16]byte]*Session`, `byClient map[string][]*Session`.
- `CreateFromSTUN(ufrag, srcAddr) (*Session, error)`: validate ufrag (§3.5), build PC with the pion settings of §7, start gathering, register in `byUfrag`, arm a 10 s auth timer.
- `HandleAuth(s, msg)`: the checks of §3.4 step 6; on success attach to the data plane.
- `AttachToRawServer(s, raw)`: `cleanup := raw.AttachClient(s.Lease, func(pkt []byte){ s.sendTun(pkt) })`; `s.cleanup = cleanup`. Inbound from the `tun` channel: `raw.InjectClientPacket(s.Lease, pkt)` (both exist, `core/go/internal/servervpn/raw_linux.go:392-442`, currently without callers).
- `Resume(sessionToken, newSession)`: if `sessionToken` matches a live or recently-closed (≤30 s) session of the same `client_id`, the new session inherits the old lease (the old `AttachClient` cleanup is not run until the new one is attached, then the old session is closed without releasing the address). This is the network-change path (§8).
- `Close(s)`: runs cleanup, removes from maps, closes PC.

`RawServer` changes (small, additive): `AttachClient` currently returns a cleanup that also **deletes `reserved[ip]`**; for resume we need a variant that attaches without releasing the reservation (`AttachClientKeepLease`), or a `ReserveFor(clientID)` call before attach. This is the only edit to `internal/servervpn`.

### 4.3 Data plane handlers

- `tun` channel: `OnMessage` → validate len ≥ 20, version 4, source address equals the lease (the same `acceptsClientPacket` checks, reused), then `InjectClientPacket`. Server→client: `deliver` callback → if `dc.BufferedAmount() > highWater` drop and count `tx_dropped_backpressure`, else `Send`. 512-slot channel from `AttachClient` already gives the queue; the BufferedAmount check avoids unbounded memory in pion.
- `dns` channel: request `{id, name, qtype}` → resolve via the server's resolvers (reuse `serverDNSResolver`/`usableDNSResolvers`, `cmd/upnd/main.go:466-519`, and the DoH fallback logic of `dns_proxy_linux.go`) → `{id, rcode, answers[]}`. With this channel the server's in-tunnel DNS proxy on 10.88.0.1 can be bypassed for tunnel-mode clients (the client sends DNS over `dns`, not UDP:53 into the tunnel), which removes the fragile in-tunnel DNS hop that was part of the earlier Android "no data" incident. Keep the in-tunnel proxy for clients that still send :53 packets (e.g. apps with hard-coded DNS).
- `s-N` streams: `OnDataChannel` for label `s-<n>` → first message `OPEN {target}` → `netpolicy.ResolveAllowed` → `net.DialTimeout` → reply `OPEN_OK` or `ERROR {code, message}` → then binary `DATA` messages relayed to/from the TCP socket; `CLOSE` → `CloseWrite` (half-close); `RESET` → close both sides. Idle timeout 15 min as today (`relayIdleTimeout`), per stream.
- Control messages are length-prefixed JSON (1-byte type + 2-byte length + body) so a single reader loop can dispatch; data messages on `s-N` are raw chunks with a 1-byte type prefix (0x01 DATA, 0x02 CLOSE, 0x03 RESET) to keep the framing minimal.

### 4.4 Listener lifecycle

`cmd/upnd/main.go`: replace `startServerListeners`'s four TCP listeners with one `webrtc.Listener` on `webrtc_port` (new `server.json` field, default 3478). `ws_port`, `tcp_tls_port`, `quic_port`, `relay_port` are removed from `serverFileConfig` and from `apps/terminal/src/server_mgmt.rs`. The systemd unit needs no new capability (UDP socket is unprivileged for port 3478; `/dev/net/tun` stays).

## 5. Channels

| Channel | Label | Mode | Purpose | Framing |
|---|---|---|---|---|
| Control | `ctrl` | reliable, ordered | `AUTH`/`AUTH_OK`/`AUTH_ERR`, `PING`/`PONG` (app-level keepalive), `STATS` (server→client counters, optional), `RECONFIG` (DNS change, lease renew), `CLOSE` | 1-byte type + 2-byte length + JSON |
| Tunnel | `tun` | **unreliable, unordered** (`Ordered:false`, `MaxRetransmits:0`) | raw IPv4 packets, one SCTP message per packet | none (message boundary = packet) |
| DNS | `dns` | reliable, ordered | DNS queries/responses | 1-byte type + 2-byte length + JSON |
| Streams | `s-<n>` | reliable, ordered | one per proxied TCP connection | `OPEN` JSON then 1-byte type + data |

### 5.1 `tun` channel details

- Created **in-band** by the client after `AUTH_OK` (`CreateDataChannel("tun", &DataChannelInit{Ordered: &f, MaxRetransmits: &zero})`), so the receiver learns the reliability parameters from DCEP. The server does not pre-create it with `Negotiated:true`.
- **Caveat to test (from the review):** pion has been reported to mishandle reliability parameters on pre-negotiated channels, and some SCTP stacks treat `MaxRetransmits: 0` as "no retransmit" only when the parameter is present in DCEP. M1 includes a test that (a) reads back `dc.Ordered()`/`dc.MaxRetransmits()` on both ends, (b) drops 1 % of packets in a loopback shim and confirms the receiver does not get duplicates and does not stall, and (c) compares in-band vs `Negotiated:true` behaviour. If in-band works, pre-negotiated is not used at all.
- **Backpressure:** before `Send`, if `BufferedAmount() > 256 KiB` (high water) drop the packet and increment `tx_dropped_backpressure`; resume when `OnBufferedAmountLow` fires at 64 KiB. Packet loss is expected and harmless (it is IP traffic; TCP inside the tunnel recovers it).
- **MTU:** `tun` MTU is 1100–1150 (default 1100). One IPv4 packet per SCTP message; a 1100-byte packet + IP/UDP/SCTP/DTLS headers stays below common path MTUs. Android's clamp (`UpnVpnService.establishInterface`, currently 1280–1500) is lowered to 1100–1150; the server interface MTU is set to the same value.
- **MSS clamp:** server-side TCP connections opened for `s-N` streams set `TCP_MAXSEG = MTU - 40` (1060 for MTU 1100) via `net.Dialer.Control`, so remote servers do not send segments the tunnel must fragment. This matters for tunnel mode; in proxy mode the server egress is normal TCP and the clamp only affects the stream framing.

### 5.2 IPv6

- **Linux server:** the `upn-srv0` interface MTU is < 1280, which by itself makes the kernel disable IPv6 on that interface; additionally set `net.ipv6.conf.upn-srv0.disable_ipv6 = 1` and add nftables rules dropping any IPv6 packet arriving on `upn-srv0` (defence in depth; `RawServer` already rejects non-IPv4 at the packet check).
- **Android:** do **not** add the IPv6 sink address (`fd00:7570:6e::2/128`) or the `::/0` route; the interface gets IPv4 only, and the TUN reader drops IPv6 packets (as `writeTunPacket` already does per packet).
- **Windows (new TUN path):** IPv4 only on the adapter, no IPv6 bindings.
- IPv6 for *targets* remains available where the server egress supports it (the `s-N` stream can dial IPv6; policy decides). Only the tunnel's inner addressing is IPv4-only.

## 6. MTU, sizes, and numbers to start with

| Parameter | Start value | Where |
|---|---|---|
| TUN MTU | 1100 (range 1100–1150) | `server.json` `mtu`, Android `TunnelPrefs`, Windows adapter |
| MSS clamp on server egress for streams | MTU − 40 = 1060 | `net.Dialer.Control` |
| `tun` BufferedAmount high / low water | 256 KiB / 64 KiB | client and server `tun` writers |
| SCTP max message size | 16384 | `SettingEngine.SetSCTPMaxMessageSize` |
| SCTP receive buffer | 4 MiB | `SettingEngine.SetSCTPMaxReceiveBufferSize` |
| ICE keepalive / disconnected / failed | 10 s / 25 s / 30 s | `SettingEngine.SetICETimeouts` |
| Unauthenticated PC lifetime | 10 s | session manager |
| Credential window | 60 s, accept current + previous | §3.2 |
| Session resume grace | 30 s | §8 |
| Per-IP session creation rate | 20/min, burst 20 (existing) | `cmd/upnd/main.go:48-56` |
| Max concurrent PeerConnections | `max_peers` (250 default) | existing |

## 7. pion settings (pinned: `github.com/pion/webrtc/v4 v4.2.32`)

Verified present in v4.2.32 (`settingengine.go`): `SetICECredentials` (l.446), `SetICETimeouts` (l.248), `SetICEMulticastDNSMode` (l.430), `SetNetworkTypes` (l.303), `SetInterfaceFilter` (l.311), `SetIPFilter` (l.319), `SetICEUDPMux` (l.500), `SetICETCPMux` (l.493), `DisableActiveTCP` (l.522), `DisableCertificateFingerprintVerification` (l.452), `SetAnsweringDTLSRole` (l.411), `SetReceiveMTU` (l.545), `SetSCTPMaxMessageSize` (l.631), `SetSCTPMaxReceiveBufferSize` (l.613), `SetDTLSClientHelloMessageHook` (l.650). `NewCertificate` (certificate.go:35) allows a persistent certificate; `DTLSTransport.GetRemoteCertificate()` (dtlstransport.go:218) gives the peer certificate; `DataChannel.BufferedAmount`/`SetBufferedAmountLowThreshold`/`OnBufferedAmountLow` exist (datachannel.go:677, 364-365).

| Setting | Value | Reason |
|---|---|---|
| `SetNetworkTypes` | `[NetworkTypeUDP4]` | UDP4 only, no IPv6 candidates, no TCP candidates |
| `SetICEMulticastDNSMode` | `ice.MulticastDNSModeDisabled` | no mDNS `.local` candidates, no local hostname leaks |
| `SetICETCPMux` / `DisableActiveTCP` | `nil` / `true` | no TCP mux, no TCP candidates (WebRTC-only over UDP) |
| `SetICEUDPMux` | server: `ice.NewUDPMuxDefault` on the single bound socket; client: a per-session `ice.NewUDPMuxDefault` over a socket the client owns, with 4 MiB kernel buffers (§15.3) | one known server port; on the client the mux is the only way to supply a socket with sized buffers |
| `SetInterfaceFilter` | reject `upn-srv0`, `tun0`, `wintun*`, Android `tun*`, loopback unless testing | never gather candidates on the tunnel interface itself (routing loop) |
| `SetICETimeouts` | 25 s disconnected, 30 s failed, 10 s keepalive | review's starting values (10–15 s keepalive, 20–30 s disconnect) |
| `SetICECredentials` | derived per window (§3.2) | credential in the ufrag; no signaling |
| `SetICEMaxBindingRequests` | default (do not raise) | keep the first STUN cheap |
| Server `DisableCertificateFingerprintVerification(true)` | only on the server, only because `AUTH` binds `cli_fp` | see §3.6 |
| Server `SetAnsweringDTLSRole(pion.DTLSRoleServer)` | explicit | server is the passive DTLS side (§15.8) |
| `Configuration.Certificates` | server: persistent cert; client: ephemeral per PC | server fingerprint is pinned in the profile |
| `Configuration.ICEServers` | empty (no STUN/TURN) | Direct-style; the server address is known |
| `SetReceiveMTU(1500)` | client and server | size of pion's ICE read buffer; must exceed pion's fixed 1191-byte SCTP outbound MTU plus DTLS overhead. The tunnel MTU (1100) is a separate value (§15.2) |

## 8. Network change, re-dial and IP resume

- Detection: a small `netwatch` (route/interface change on Windows via `NotifyIpInterfaceChange`, on Linux via netlink, on Android via `ConnectivityManager.NetworkCallback`) plus pion's own ICE state (`Disconnected` → 10 s grace) triggers a re-dial.
- **New PeerConnection on new sockets** — never try to migrate the existing one (ICE restart on the same PC keeps the old socket). The client closes the old PC and opens a fresh one with new window credentials (§3.2) and new ephemeral ports.
- **IP resume:** the client sends `AUTH { …, resume_token: <session_token from AUTH_OK> }`. The server looks up `byToken`: if the old session is still attached (or was closed ≤ 30 s ago) and the `client_id` matches, the new session inherits the lease and the old session is closed without releasing the reservation (§4.2). The client keeps the same tunnel IP, so existing TCP connections inside the tunnel survive (they see a short stall, not a reset).
- If resume fails (token unknown/expired), a fresh lease is allocated and the client's tunnel interface is re-addressed; the controller surfaces this as a brief `Reconnecting` state.
- State machine (controller, `internal/controller/controller.go`): `Disconnected → EndpointReachable (profile valid, UDP socket bound) → SessionEstablishing (STUN/DTLS) → Authenticated (AUTH_OK) → DataPlaneOperational (tun channel open and first packet round-trip confirmed)`. Any failure maps to `Error{stage}`; `DataPlaneOperational` is only set after a probe through the `tun`/`s-N` path succeeds, not after `AUTH_OK`. The existing `DataPathProbe` (Android) and `transport/diag.go` `EgressIP` become the probe behind this state, with the deterministic target from audit §10.3 preferred over public IP services.

## 9. File-by-file plan

### 9.1 New: `core/go/internal/webrtc/`

| File | Contents |
|---|---|
| `doc.go` | package doc: the Direct-style flow, invariants (no forwarding before AUTH), pointers to the audit |
| `creds.go` | `DeriveCredentials(K, win)`, `ParseUsername`, `CredentialIndex` (ufrag→client record for win, win-1, rebuilt on reload), `TestCredentialRoundTrip` |
| `sdp.go` | `SynthesizeServerDescription(ep, srvUfrag, srvPwd, fp, mtu)`, `SynthesizeClientDescription(ep, cliUfrag, cliPwd, fp, mtu)` — pure functions, table-driven tests |
| `settings.go` | `ClientSettings(cfg)`, `ServerSettings(cfg)` returning `webrtc.SettingEngine` + `webrtc.Configuration` with every row of §7; `PersistentCertificate(keyPath, certPath)`; `LoadOrCreateDTLSCert` |
| `listener.go` | UDP socket, STUN parsing, `sessionMux` (ice.UDPMux), `CreateFromSTUN`, counters |
| `session.go` | `Session`, `Manager`, auth state machine, lease/resume, close/reap |
| `channels.go` | `ctrl`/`dns`/`s-N` framing, `OPEN/DATA/CLOSE/RESET/ERROR`, `tun` send with backpressure, counters |
| `client.go` | `Dial(ctx, SessionConfig) (Session, error)`: build descriptions, create PC, wait for `AUTH_OK`, open `tun`, return; implements `transportiface.Session` |
| `stats.go` | `Counters` struct with atomic fields, `Snapshot()` |
| `webrtc_test.go`, `loopback_test.go` | unit tests and an in-process client↔listener test over 127.0.0.1 UDP (no TUN needed) |

### 9.2 Changed: `core/go`

| File | Change |
|---|---|
| `cmd/upnd/main.go` | replace `startServerListeners`/`listenTCP`/`handleAccepted`/`serveTunnelListener`/`serveWebSocketUpgrade`/`serverTLSConfig`/`generateSelfSigned`/`writeServerPin` with `webrtc.Listener`; remove `handleTunnelConn`/`handleRawTunnelConn`/`authorize`/`idleConn`; keep `clients.json` loader (add `credential_key`), rate limiter, `RawServer` wiring, `CoreVersion`; new flags `-webrtc-port` default 3478 |
| `internal/webrtc/server_adapter.go` | implements the server's `StreamOpener` (netpolicy + dial + MSS clamp), `Resolver`, `RawAttach` (wraps `RawServer.AttachClient`/`InjectClientPacket`) so `internal/webrtc` does not import `servervpn` directly (keeps the package testable on non-Linux) |
| `internal/servervpn/raw_linux.go` | add `AttachClientKeepLease` (or `Reserve`+`Attach`), leave `AttachClient`/`InjectClientPacket` as they are; add counters from audit §10 |
| `internal/transportiface/` (new) | `Transport`, `Session`, `PacketChannel`, `Stream`, `Stats` (§2.1) |
| `transport/transport.go` | `LocalProxy` gets a `transportiface.Transport` instead of `SetTransportMode`; `dialUpstream` becomes `session.OpenStream(ctx, target)`; `relay` gets proper half-close (`CloseWrite` → `CLOSE`, `RESET` on error); `ProbeEndpoint` → `transport.Probe` (UDP reachability via STUN); `VerifySession` → `session.AuthCheck` (a `PING` on `ctrl`) |
| `internal/controller/controller.go` | new state list and connect sequence (§8); `SetTransport` removed; `performConnect` = profile validate → `transport.Connect` → probe → `DataPlaneOperational` → sysproxy/DNS; TUN mode uses the new `tun` channel; `cancel_connect` cancels the context |
| `internal/ipc/server.go` | `set_transport` kept as a no-op that accepts only `"webrtc"` (and maps `"wss"`/`"tcp"` to it with a deprecation notice, so old UIs do not break); `get_status` gains `state`, `stage`, `stats`; `set_dpi_vector` removed; new `get_stats` |
| `internal/config/upn_config.go` | `upn://v2` decode/encode, Ed25519 signature verify, new fields (§3.1), AAD prefix `upn-config-v2`; v1 profiles are rejected with a clear "re-import a v2 profile" error |
| `internal/profile/store.go` | store v2 profiles, remember the pinned Ed25519 key, surface fingerprint/expiry |
| `tunnel/tunnel.go` (+ new `tunnel_windows.go`, `tunnel_linux.go`, `tunnel_android.go` via build tags) | real TUN: Wintun on Windows (create adapter, MTU 1100, IPv4 route 0.0.0.0/0, DNS), `tun` device on Linux, Android stays in Java; `PrepareAndActivate` returns a handle the controller can feed from `Session.Tun()` |
| `cmd/labtest` (temporary) | deleted (done before this commit) |
| Removed | `internal/wsconn/`, `internal/dpi/`, `transport/ws.go`, `pool.go`, `warmpool.go`, `tune.go`, `pin.go`, `dpi_oob.go`; `github.com/gorilla/websocket` from `go.mod` |
| `go.mod` | add `github.com/pion/webrtc/v4 v4.2.32`, `github.com/pion/ice/v4` (transitive, pin via go.mod), `github.com/pion/sctp`, `github.com/pion/dtls/v3 v3.1.16`; `github.com/pion/stun/v4 v4.0.1` for the listener's STUN parse; remove gorilla/websocket |

### 9.3 Changed: Rust (desktop/terminal)

| File | Change |
|---|---|
| `apps/shared/src/models.rs` | `TransportMode` becomes a single value `Webrtc` (kept as an enum for IPC compatibility) |
| `apps/shared/src/ipc.rs` | `set_transport("webrtc")`; new `get_stats`; no `set_dpi_vector` |
| `apps/desktop/src/ui/settings.rs` | remove the TCP/WSS toggle; show state/stage, endpoint, port, DTLS fingerprint, session stats (counters from `get_stats`) |
| `apps/terminal/src/server_mgmt.rs` | `server.json` fields `webrtc_port` (default 3478), no `ws_port`/`tcp_tls_port`/`quic_port`/`relay_port`; generate Ed25519 identity + persistent DTLS cert + `credential_key`; emit `upn://v2` with `dtls_fingerprint`, `server_identity_ed25519`, signature; `add-client` prints the token once |
| `apps/terminal/src/ui.rs` | status text for the new states |

### 9.4 Changed: Android

| File | Change |
|---|---|
| `UpnVpnService.java` | `runConnect`: replace socket/TLS/WSS + UPN2 with `WebrtcSession.connect(profile)` (gomobile); `establishInterface`: IPv4 only, no IPv6 sink address/route, MTU 1100–1150; `startIoThreads`: TUN reader → `session.sendTunPacket(pkt)` (unreliable channel), `session.onTunPacket` → TUN write; `writeTunPacket` drops IPv6 and oversize |
| `TransportPrefs.java`, `WebSocketStream.java` | removed |
| `DataPathProbe.java` | unchanged logic; probe target can be the deterministic in-tunnel target (§8) with public-IP services as fallback |
| `TunnelState.java` | states from §8 (`EndpointReachable` … `DataPlaneOperational`), `stage` for errors |
| new `WebrtcBridge.java` | JNI/gomobile wrapper: `connect(profileJSON)`, `sendTun(byte[])`, `onTunPacket(callback)`, `openStream(target)`, `dns(name)`, `stats()`, `close()` |
| `core/go/mobile/` (new, `gomobile bind`) | exported Go API for the bridge: `Connect(profile string, cfg Config) (*Session, error)`, `(*Session).SendTun([]byte) error`, `(*Session).SetTunCallback(func([]byte))`, `(*Session).OpenStream(string) (Stream, error)`, `(*Session).Stats() string`, `Close()`; build tags `android`; no `servervpn` import |
| Android tests | unit tests for MTU/IPv6 handling; instrumentation test on a device/emulator for connect + probe + counters |

### 9.5 Build, packaging, docs

- `server/installer/install.sh`: create `/etc/upn/certs/identity_ed25519.key` (0600), DTLS cert, print fingerprint; open UDP 3478 in the firewall hint (or chosen port); no TLS cert for a listener any more.
- `server/service/upn-server.service`: unchanged capabilities; `After=network-online.target`.
- `docs/`: this plan, audit and baseline; `protocol/configuration/v2.md` for the new profile (not in this phase); `protocol/ipc/v1.md` updated when the IPC changes.
- Version strings: `CoreVersion` stays `"1.0"`; the profile says `protocol_version: "2"`.

## 10. Dependencies (pinned)

| Module | Version | Use |
|---|---|---|
| `github.com/pion/webrtc/v4` | `v4.2.32` (latest at 2026-12-27) | PeerConnection, data channels, SettingEngine |
| `github.com/pion/ice/v4` | resolved transitively; pinned in `go.mod` | `UDPMux`, `MulticastDNSMode`, `NetworkTypeUDP4` |
| `github.com/pion/dtls/v3` | `v3.1.16` | DTLS (via webrtc); also the replace target for covert-dtls |
| `github.com/pion/sctp` | transitive | SCTP |
| `github.com/pion/stun/v4` | `v4.0.1` | listener's STUN parse (§15.4) |
| `github.com/psiphon-labs/covert-dtls` | `v0.0.0-20260423180104-2d3b15cbc8be` (evaluation only, M8) | DTLS ClientHello mimicry via `replace github.com/pion/dtls/v3 => …`; must be API-compatible; evaluated, not committed to the product until the milestone passes |
| removed | `github.com/gorilla/websocket` | — |

`go.mod` moves to `go 1.24.0` (required by pion/webrtc v4.2.32, §15.4); the toolchain used for the baseline is go1.27.3.

## 11. Milestones

Each milestone ends with a runnable check and a number recorded against the baseline. Phases 0–2 are this commit.

| # | Milestone | Deliverable | Exit criterion |
|---|---|---|---|
| 0–2 | Audit, baseline, plan | this commit on `webrtc/migration` | three docs committed; `main`/`v1.0` untouched |
| 3 | **M1: pion spike, loopback** | `internal/webrtc` spike: `creds.go`, `sdp.go`, `listener.go`, `client.go`; in-process test over 127.0.0.1 | client↔listener session authenticates with derived credentials; `tun` channel created in-band reads back `Ordered=false`, `MaxRetransmits=0` on both ends; a 1 % loss shim shows no duplicates/stall; the pre-negotiated-channel caveat is settled by test; 5-minute soak with 32 MiB transfers without leak (goroutine count stable) |
| 4 | **M2: server data plane** | `session.go`, `channels.go`, `server_adapter.go`; `RawServer` attach/resume + counters | `s-N` stream to a local HTTP target returns the 32 MiB payload byte-exact; `tun` packet round-trip via `AttachClient`/`InjectClientPacket`; `dns` channel resolves; `AUTH` failure cases (wrong mac, wrong fp, expired, revoked) all rejected and counted; no forwarding before `AUTH_OK` proven by test |
| 5 | **M3: client core, controller, proxy** | `transportiface`, `client.go`, `LocalProxy` on sessions, controller states, IPC `get_stats` | desktop-equivalent flow in Go: profile → `Connect` → `DataPlaneOperational` → SOCKS5 and HTTP CONNECT through `s-N` streams; half-close test (no `Content-Length` response completes); reconnect after killing the server session; `DataPlaneOperational` is only set after a real probe |
| 6 | **M4: Windows TUN + Rust UI** | `tunnel_windows.go` (Wintun), settings/terminal changes, installer emits `upn://v2` | On the user's Windows PC: `upn://v2` import, connect in TUN mode, probe verified, browser traffic flows, route/DNS restored on disconnect; System Proxy mode still works through `s-N` streams; counters from `get_stats` show non-zero at every hop |
| 7 | **M5: Android** | gomobile module, `WebrtcBridge`, `UpnVpnService` changes, IPv4-only interface | On a device: connect, `DataPathProbe` VERIFIED, browse, network change (Wi-Fi↔LTE) resumes same IP and existing TCP connection survives; MTU 1100; no IPv6 address on the interface |
| 8 | **M6: MTU/IPv6/network-change hardening** | MSS clamp, IPv6 firewall rules, resume token, state machine | `tc netem` loss/latency runs (0/1/3 % loss, 50/150 ms RTT) recorded; throughput vs baseline table filled; resume within 30 s passes; resume after 30 s allocates a new lease and re-addresses |
| 9 | **M7: DPI / port policy** | default port 3478 (per-server, 8443/2053 alternates); evaluate covert-dtls | From a network that filters the default port, connect on an alternate port; covert-dtls evaluation report: does the mimicry pass the target DPI, what it costs, whether it is committed. Traffic shape is not hidden by padding (state this in the docs; padding is not a goal of this milestone) |
| 10 | **M8: legacy removal and rollout** | delete WSS/TCP code, DPI code, old profile v1 support; installer migration; release notes | `go test ./...`, Rust tests, Android unit tests green; no `gorilla/websocket`, `wsconn`, `dpi` in tree; a v1 profile fails with the re-import message; rollback = previous release binary (the branch is not merged until M4–M5 pass on the user's machines) |

## 12. Test and measurement plan

- **Unit**: credential derivation/parsing (property tests: any K/win yields ice-char strings, lengths within RFC 8445), SDP synthesis (golden files), STUN username parse, channel framing round-trips, `AUTH` rejection matrix.
- **In-process integration** (no TUN): client ↔ listener over loopback UDP with a lossy shim (drop 1 %, reorder, duplicate) for the `tun` channel; `s-N` streams against a local HTTP server; `dns` channel against a local resolver.
- **Lab**: two `upnd` instances (root lab with `allow_private_targets: false` for egress checks), the same bench harness as the baseline so the numbers are comparable: connect time (STUN+DTLS+AUTH), download/upload 32 MiB, RTT 64-byte, 4 concurrent streams, SOCKS5 setup, 1 MiB SOCKS5 download. Rows to fill in the baseline's table: `webrtc tun` and `webrtc s-N`.
- **Network emulation**: `tc netem` on loopback (loss 0/1/3 %, delay 50/150 ms) — the numbers that matter for SCTP congestion behaviour.
- **Soak**: 1 hour with periodic traffic, watching goroutines, `BufferedAmount` high-water hits, session count, RSS.
- **Platform checks**: Windows 11 (TUN and System Proxy), Android 12+ device (Wi-Fi/LTE switch), the user's real network (Iran) for port/DPI behaviour.

## 13. Risks

### Top production risks (from the review, kept)
1. **Single transport on a single IP/port, with no out-of-band profile delivery.** If the server IP or the UDP port is filtered, the client cannot connect and cannot be told about an alternate endpoint, because the only way to update a profile is to import a new one by hand. Mitigations in this plan: per-server port choice (3478 default, 8443/2053 alternates), the profile can carry several `server_endpoints` (multiple ports/IPs), the profile's `expires_at` and the installer's output tell the user when to expect a new profile. There is no automated fallback channel.
2. **The existing "connects but no data" bug carries over.** The WebRTC path reuses the server TUN/NAT, `RawServer`, the Android `VpnService` and (on Windows) a brand-new TUN adapter, so any hop that is broken today stays broken. Mitigation: audit §10's counter table is built into the new channels from M2 and the decision walk is run on Windows and Android *before* the transport is removed; `DataPlaneOperational` requires a probe, not just `AUTH_OK`.
3. **SCTP throughput on lossy links.** SCTP's congestion control and the unreliable/unordered mode's lack of retransmission mean that TCP-in-TCP behaves differently from today: packet loss inside the tunnel is recovered by the inner TCP, but SCTP's own congestion response to loss (and the user-space DTLS/SCTP cost) can cap throughput well below the baseline's loopback 2.5–4.8 Gbit/s. Mitigation: netem measurements at 0/1/3 % loss in M6 before rollout; the `tun` channel's drop-on-backpressure keeps memory bounded; `SetSCTPMaxReceiveBufferSize` tuned; if throughput is unacceptable, the fallback is the interface-level one (§1), not a hack in the channel.

### Secondary risks
- **pion Direct-style bootstrap is unusual**: creating a PeerConnection from a STUN packet with a synthetic remote description relies on `DisableCertificateFingerprintVerification` and on the mux registering the ufrag before the next packet. M1 is a time-boxed spike; if the first-packet race is fragile, the client retransmit covers it (and the plan keeps a 500 ms buffer/replay as a fallback).
- **Pre-negotiated data channels** have a reported reliability-parameter bug in pion; the plan avoids `Negotiated:true` entirely unless M1 proves otherwise.
- **Windows TUN is new code**, not a migration: Wintun adapter creation, route and DNS handling on Windows carry their own bugs and need the user's PC for testing (M4).
- **Covert-dtls** may not be API-compatible with pion's DTLS usage or may not help against the target DPI; it is an evaluation milestone, not a dependency of the product.
- **Installer/profile break**: `upn://v1` profiles stop working at M8; users must re-import. The installer's `add-client` output and the error message must make that obvious.
- **Rate limit**: 20 session creations/min per IP is low for a reconnect storm after a network flap; the resume path avoids new sessions where possible, and the limit may need raising for authenticated reconnects (a change to `authAttemptsPerMinute`, not to the protocol).

## 14. Open questions for the owner
1. Windows: is TUN mode required at launch, or is System Proxy mode (through `s-N` streams) acceptable for the first WebRTC release with TUN following in M4? The plan builds both, in that order.
2. Server port: accept 3478 as the default, or prefer a random high port per server (the review allows either)?
3. Multiple `server_endpoints` in one profile: useful as a hedge against a blocked port; the plan supports the field, the installer can emit one endpoint per chosen port.

## 15. M1 spike results (pion v4.2.32, loopback) — changes to this plan

The M1 spike is `core/go/internal/webrtc` (`creds.go`, `sdp.go`, `settings.go`, `listener.go`, `client.go` and its tests). Every M1 exit criterion passes over loopback; the numbers are in the commit message. Where this section conflicts with text above, this section wins.

1. **The synthesized server description needs an `a=candidate` line, not just `c=` and the m-line port.** pion/webrtc v4.2.32 builds remote candidates only from `a=candidate` attributes (`extractICEDetailsFromMedia`, `sdp.go`); the `c=` address and the m-line port of a remote description are ignored. Without the line the client fails with `Failed to ping without candidate pairs`. `SynthesizeServerDescription` emits `a=candidate:1 1 udp 2122260223 <ip> <port> typ host ufrag <srv-ufrag>` and `a=end-of-candidates`. The client's synthesized offer stays candidate-less: the server learns the client's address as a peer-reflexive candidate from its first STUN request, which is what §3.4 wants.
2. **`SetReceiveMTU` is pion's ICE read buffer, not the tunnel MTU; it must stay at 1500.** pion/webrtc hardcodes the SCTP outbound MTU at 1191 bytes (`sctpOutboundMTU`, `constants.go:45`) and has no setter for it. With `SetReceiveMTU(1100)` the ICE transport drops its own full-size datagrams (`mux: failed to read from packetio.Buffer short buffer`): measured, a 16 KiB echo message never arrived, and the 1 KiB tun test only passed because those datagrams happened to fit. The spike uses `SetReceiveMTU(1500)` and keeps the tunnel MTU (1100) as the TUN/advertised value only. Consequence for §6: a 1100-byte tun packet plus its prefix fits one SCTP chunk, outer datagram about 1150–1170 bytes; a larger message (the `s-N` streams) is fragmented by SCTP into ~1191-byte chunks, outer datagram about 1230 bytes, so the path MTU must be at least 1280 or the stream channels must cap their message size. Add to M6: capture the outer datagram sizes with tcpdump.
3. **Kernel UDP socket buffers on both ends.** With the kernel default receive buffer (~208 KiB) a burst of 2000 × 1 KiB datagrams loses 7–12 % on loopback with zero network loss, and SCTP cannot tell that from network loss. The listener sets `SO_RCVBUF` 4 MiB and `SO_SNDBUF` 1 MiB on its socket. The client had no socket of its own (pion creates one internally and exposes no buffer hook), so `Dial` now creates the socket itself and wraps it in a per-session `ice.NewUDPMuxDefault` through `SetICEUDPMux` — the only pion API that accepts a caller-supplied socket. Effects: the client source port is stable for the life of the session, a new socket is created per session (§8's "new PeerConnection on new sockets" still holds), and `Session.Close` closes the mux, which closes the socket.
4. **Toolchain and modules.** pion/webrtc v4.2.32 requires `go 1.24.0`, so `core/go/go.mod` moves from `go 1.23` to `go 1.24.0` (it also pulls x/crypto v0.48.0, x/net v0.50.0, x/sys v0.41.0). pion/stun is **v4** (`github.com/pion/stun/v4 v4.0.1`), not v3. Direct requires after `go mod tidy`: `github.com/pion/webrtc/v4 v4.2.32`, `github.com/pion/ice/v4 v4.4.11`, `github.com/pion/stun/v4 v4.0.1`.
5. **Credential derivation as implemented (§3.2's sketch is close but not exact).** The PRF transcript includes the client id: `prf(label, win) = HMAC-SHA256(K, "upn-cred-v2|" || client_id || "|" || label || "|" || win)[0:12]`, with labels `s-ufrag`, `s-pwd`, `s-pwd2`, `c-ufrag`, `c-pwd`, `c-pwd2`; `srv_ufrag = "upn" + hex(prf("s-ufrag", win))` (27 chars), `srv_pwd = hex(prf("s-pwd", win)) || hex(prf("s-pwd2", win))` (48 chars), the client values the same way. `K = SHA-256("upn-cred-v2|" || lower(auth_token_hex))`. The registry accepts windows `win` and `win-1`. The installer and the Android client should copy `creds.go`, not the §3.2 formula.
6. **Pre-negotiated channels: settled, and not used.** With `Negotiated:true` pion skips DCEP, so each side reports only the parameters it created the channel with: a client channel created `Ordered:false, MaxRetransmits:0` was reported by the server as `Ordered:true, MaxRetransmits:nil`, and messages still flowed — the mismatch is silent. The in-band (DCEP) channel reads back `Ordered=false, MaxRetransmits=0` on both ends. §5.1 stands.
7. **Direct-style bootstrap timing.** The first STUN request is consumed to create the session and is dropped; pion's retransmission lands on the registered ufrag. Full setup (STUN + DTLS + ctrl DCEP + AUTH + tun DCEP) on loopback: 255–262 ms typical, 59 ms best. No replay buffer for the first packet is needed; the retransmit covers it.
8. **`SetAnsweringDTLSRole` takes `pion.DTLSRoleServer`** (`webrtc.DTLSRole`), not `dtls.ConnectionRoleServer`. The client keeps SDP fingerprint verification on: the fingerprint in the synthesized answer is the profile's pinned value, so DTLS fails if the server presents anything else.
9. **Not measured by the spike**: real-network loss and latency (M6 netem), ICE timeout behaviour across a stall, resume (§8), `s-N` throughput, and everything Windows/Android. The 1 % shim result and the 5-minute soak are loopback-only numbers.
10. **Measured loopback results, and one concurrency fix the race detector found.** `go test -race` flagged two races in the first draft: `Listener.mux` was written in `Listen` while the mux read loop, started inside `NewUDPMuxDefault`, could already call `onUnhandledPacket`; and `ServerSession.authTimer` was written in `createSession` after the session had become reachable from pion's data-channel goroutines. Both are fixed (the mux sits behind an `atomic.Pointer`; the auth timer is armed before the session is published and guarded by the session mutex), and `go test -race ./internal/webrtc/` is clean. Numbers on this sandbox (Linux, 127.0.0.1): 1 % drop shim, 2000 × 1000 B each way → 1.00 % lost client→server and 0.75 % server→client, 0 duplicates, max gap 39–41 ms, stream drained in 530–790 ms; 5-minute soak, 116 rounds each of 32 MiB up (ctrl echo, sha256 verified) and 32 MiB down (tun) → 3711 MiB up, 3712 MiB down delivered 100.000 %, up 17–48 MiB/s, down 20–27 MiB/s, goroutines 2 after close (baseline 3, worst 6 right after close), heap 4 MiB. All loopback with no netem: not a prediction for real links.

## 16. M2 results — server data plane and `upnd` wiring (changes to this plan)

M2 added the server data plane (`internal/webrtc/session.go`, `channels.go`, `server_adapter.go`, `stats.go`, `clamp_*.go`), the `RawServer` attach/resume split and per-hop counters (`internal/servervpn/raw_stats.go`, `raw_linux.go`, `raw_other.go`), and the first `upnd` wiring (`cmd/upnd/webrtc_server.go`, `main.go`). Everything below was verified on the sandbox against the real daemon; nothing here changes the milestones.

1. **Resume uses credential slots, not a new protocol.** Two sessions of the same client in the same credential window derive the same ICE ufrag, and the STUN demux keys sessions by ufrag, so a resumed session would be fed into the old PeerConnection. Fix: `CredentialSlots = 4`. `DeriveCredentialsSlot(clientID, K, window, slot)` appends `#<slot>` to every PRF label for slot > 0 (slot 0 is byte-identical to M1, so existing tests and ufrags keep working); the registry publishes windows `w`, `w-1` × slots 0..3. `DialConfig.Slot` selects the slot, and a client that resumes must pick a slot different from the one the old session used (the old session's slot is only free again once it has closed). A new session presenting a valid `resume_token` for the same client id claims the lease (live handover: old session detached and closed without releasing the address; or within the grace after close) and counts `ResumeHits`.
2. **The resume token rotates on every claim.** `claimToken` moves the lease to a freshly generated token and deletes the old one, so the token that travelled on the old connection is spent. `AUTH_OK.session_token` therefore always changes after a resume; the tests assert this.
3. **Resume is per listener.** Each UDP port in `webrtc_alt_ports` is an independent `Listener` with its own session table, token table and counters, sharing the registry, identity, data plane, stream dialer, resolver and rate limiter. A client can only resume on the port its token was issued on; if a client moves to an alt port it gets a fresh lease. Alt ports are for reachability/censorship, not for cross-port resume.
4. **Stream framing is a 1-byte type, no length prefix** (deviation from §5's 2-byte length sketch): `0x01` data, `0x02` half-close (CloseWrite), `0x03` reset, carried in reliable, ordered SCTP messages, so message boundaries already delimit frames; data is chunked at 12 KiB. Each `s-N` channel is exactly one TCP connection opened by the server's `StreamDialer` to `host:port` after a JSON `{"type":"open","target":"host:port"}` and answered with `{"type":"open_ok"}` or `{"type":"error","code":...}` (`not_authenticated`, `invalid_target`, `destination_denied`, `dial_failed`, `streams_unavailable`). Idle streams time out after 15 min. `StreamError` carries the code to the caller.
5. **`resume_token` is carried in the AUTH JSON but is not part of the MAC transcript.** The MAC already binds `K`, both DTLS fingerprints, client id, timestamp and nonce inside the DTLS-authenticated channel; the token is only a lease hint. A token presented by another client id is ignored and the session gets a fresh lease (`TestResumeTokenNotBoundToClient`).
6. **Leases are kept for a grace period after close.** `ListenerConfig.ResumeGrace` (default 30 s; negative = release immediately, used by tests): on close the session detaches from the data plane at once but the address stays reserved (not attached) until the grace expires, so a reconnect after a network change resumes the same address. This is what the new `RawServer.AttachClientKeepLease` exists for; `AttachClient` keeps its old semantics (detach releases the reservation) and both share `attachClient(ip, deliver, keepLease)`. A session that never authenticates releases its lease on close/rejection.
7. **No forwarding before `AUTH_OK` is enforced at three points**: `tun` packets before auth increment `RxUnauthed` and are dropped; `dns` queries before auth increment `RxUnauthed` and are ignored; an `s-N` open before auth is answered with `not_authenticated` and the channel is closed. `ping` is answered only after auth. `TestNoForwardingBeforeAuth` proves the data plane, stream opener and resolver are never called (0 reserves, 0 attaches, 0 injects, 0 dials) and `auth_timeout` is counted.
8. **Per-hop counters** (`servervpn.RawCounters` via `RawServer.Counters()`): `RxFrames/RxBytes/RxInvalid/RxSrcMismatch/RxPolicyDeny/RxNoClient/DNSQueries/TunWritten/TunWriteErr/TunRead/RouteNoClient/TxQueued/TxQueueDropped/TxDelivered/TxWritten/TxWriteErr`, plus the WebRTC side (`SessionCounters`: rx/tx frames, bytes, drops, unauthed, policy deny, DNS, streams opened/denied/failed, resume hits; `ListenerCounters`: sessions created/closed, auth OK/failed, rejects by code, unknown ufrag, rate-limited, max sessions, create failures, resume hits). This is the audit §10 counter table the Windows/Android no-data investigation needs; it is in place for both transports because both go through `RawServer`.
9. **Adapters live outside the transport package where they touch `upnd`.** `netpolicy` and upstream DNS are adapted in `internal/webrtc/server_adapter.go` (`StreamDialer`, `UpstreamResolver`); the `RawServer` → `DataPlane` bridge (`rawDataPlane`) is in `cmd/upnd/webrtc_server.go`, because `servervpn` must not import `webrtc`. On Linux the stream dialer clamps `TCP_MAXSEG` to `mtu - 40` (`clamp_linux.go`; no-op elsewhere).
10. **The `dns` channel queries the configured upstreams itself** (UDP, TCP retry on truncation, 5 s timeout) rather than going through `RawServer`'s in-tunnel DNS proxy; with no resolver configured it answers RCODE 2 (`dns_unavailable`). `RawServer`'s proxy stays for the legacy transports; unifying them is not required by any milestone.
11. **`clients.json` needs a new field for WebRTC**: `credential_key` = hex of `SHA256("upn-cred-v2|" + lowercase(token))` (`webrtc.CredentialKey`), alongside `auth_token_sha256`. The server never stores the token, so the key cannot be derived from the hash; records without `credential_key` keep working on the legacy transports but cannot open a WebRTC session. The daemon diffs `clients.json` into the registry every 5 s (revoked → `Set(id, key, true)`, removed → `Set(id, nil, false)`). The installer/`add-client` path must emit this field (M7/M8).
12. **Server identity and pin.** `webrtc.LoadOrCreateIdentity` stores a self-signed ECDSA P-256 certificate and key (`certs/webrtc_dtls_cert.pem` 0644, `certs/webrtc_dtls_key.pem` 0600, overridable with `webrtc_dtls_cert_path` / `webrtc_dtls_key_path`), written atomically, loaded on restart so the pin is stable; `upnd` writes `certs/webrtc.pin` (`sha-256 AA:BB:...`) next to it. Trap found and fixed: `pion/webrtc.NewCertificate(key, tpl)` re-signs its template, so wrapping a parsed certificate with it yields a *different* certificate (and a different fingerprint) on every call — the first daemon build logged and pinned a fingerprint that did not match the certificate file and changed on restart. Identity code now uses `pion.CertificateFromX509` and computes the fingerprint directly over `cert.Raw`; `TestLoadOrCreateIdentityPersists` locks this down (file bytes, fingerprint, restart stability, SDP `a=fingerprint`, key mode, corrupt key rejected).
13. **Pre-auth stream ordering fix.** `go test -race` exposed a timing hole: the server used to answer an `s-N` open *before* reading the open request, so the reply could be sent before the client had installed its message handler, and `OpenStream` timed out. The server now waits for the first message (the open request) and only then checks auth and replies; `TestNoForwardingBeforeAuth` passes 15/15 under `-race`.
14. **`upnd` configuration** (all optional; legacy listeners unchanged): `webrtc_port` (number, enables the UDP listener when non-zero), `webrtc_alt_ports` (array), `webrtc_dtls_cert_path`, `webrtc_dtls_key_path`. The listener uses the server `mtu`, the shared egress `netpolicy`, the same `dns_resolvers`, the shared per-IP rate limiter (`AllowSession`) and `max_peers` as the session cap, a 30 s resume grace and a 10 s auth timeout. Logs `upnd server listening WebRTC on udp 0.0.0.0:<port> (... DTLS fingerprint ..., mtu ..., max_peers=...)` and one line per authenticated session.
15. **Test results (this sandbox, Linux, 127.0.0.1).** `go test ./...` all packages ok; `go vet ./...` clean; `go test -race ./internal/webrtc/ ./internal/servervpn/ ./cmd/upnd/` clean. M2 exit criteria: `TestStreamsHTTP32MiB` — 32 MiB (33,554,432 bytes) over `s-1` from a local HTTP target byte-exact (sha-256 equal) in ≈0.62 s (≈51 MiB/s) with `StreamBytesDown == 33488 + size`; `TestTunRoundTripDataPlane` — tun packet injected via `InjectClientPacket`, delivered by `AttachClientKeepLease`, returned via `InjectClientPacket`; `TestDNSChannelResolves` — A/AAAA answers over the `dns` channel against a local test DNS server; `TestAuthFailuresRejectedAndCounted` — wrong MAC, wrong server fingerprint, wrong client fingerprint, expired timestamp, wrong client id, revoked-after-session-created (all `auth_failed`/`revoked`, counted) and revoked-before-connect (unknown ufrag, counted, no session); `TestNoForwardingBeforeAuth`; `TestResumeSameLease`, `TestResumeTokenNotBoundToClient`, `TestAuthOKMessageShape`; `TestAttachClientKeepLease`, `TestTxQueueDropped` in `servervpn`; `TestLoadOrCreateIdentityPersists`.
16. **Real-daemon check** (`upnd` built from the branch, run as root on the lab config with `webrtc_port: 3478`, `webrtc_alt_ports: [3479]`, `mtu: 1100`, `allow_private_targets: true`, `credential_key` in `clients.json`; `TestLabDaemon`, env-gated by `UPN_WEBRTC_LAB_*`, skipped by default): session up in 258–263 ms with `vpn_ip=10.88.0.2..6`, `mtu=1100`, `dns=10.88.0.1`, 32-hex `session_token`; ICMP echo to the tunnel gateway 10.88.0.1 round trip 0.4–0.6 ms through the real TUN; `example.com` resolved over the `dns` channel in 1.4–3 ms; `GET /blob32m.bin` over `s-1` returned 33,554,432 body bytes in 690–738 ms (43–46 MiB/s), sha-256 equal to the file; resume on slot 1 kept the same lease with a new token; a wrong token never came up (rejected at ICE). Both legacy listeners (8443/tcp, 9443/tcp) and the WebRTC UDP ports were listening at the same time. The lab daemon now runs the branch build at `/tmp/upnlab/upnd-m2` with `/tmp/upnlab/etc/server.json`; the old config and binary are kept as `*-legacy-backup.json` and `/tmp/upnlab/upnd`.
17. **Not covered yet**: the client-side local proxy / controller and Rust/Android wiring (M3+), real-network loss/latency (M6 netem), Windows/Android, and per-listener counter export over IPC (the counters exist in-process; exposing them on the control socket is an M3/M4 item).

## 17. M3 results — client core, controller and proxy (changes to this plan)

M3 added the transport boundary (`internal/transportiface`), the WebRTC client transport (`internal/webrtc/client_transport.go`, `client.go`, `client_liveness.go`, `channels.go`), `LocalProxy` on `s-N` streams (`transport/transport.go`, `dpi_oob.go`), the controller states, probe and reconnect loop (`internal/controller/webrtc.go`, `controller.go`), the `upn://v2` profile format (`internal/config/upn_config_v2.go`), `get_stats` and `import_profile {uri, password}` over IPC, and `upnd -import-profile`. Legacy transports are untouched and remain the default; nothing here changes the milestones.

1. **The transport boundary is `internal/transportiface`, with no pion import.** `Transport{Name() string; Connect(ctx, SessionConfig) (Session, error)}`; `SessionConfig{Endpoints []Endpoint, ClientID, AuthToken, Key, MTU, ResumeToken, Slot, AuthTimeout, OnStage}`; `Session{Tun() PacketChannel; OpenStream(ctx, target) (Stream, error); Resolve(ctx, name, qtype) ([]net.IP, error); Probe(ctx) (ProbeResult, error); Ping(ctx) (time.Duration, error); Info() SessionInfo; Stats() Stats; Done() <-chan struct{}; Close() error}`. `Stream` is `io.ReadWriteCloser` plus `CloseWrite()` and `Reset()`. This is wider than the §2.1 sketch: `Probe`, `Ping`, `Info`, `Stats`, `Done` and `SessionInfo.Endpoint` were added because the controller needs a real liveness probe, a ctrl round trip, session identity (endpoint for exit-node reporting, resume token for reconnect), counters for `get_stats`, and a death signal for the reconnect loop. `Transport.Connect` tries `Endpoints` in order, derives `Key = CredentialKey(AuthToken)` when `Key` is nil, and uses an attempt timeout of `AuthTimeout + 15 s` (20 s default). The legacy TCP/WSS data plane does not implement this interface; it stays in `transport.LocalProxy` until M8.
2. **What the in-tunnel probe is.** `Session.Probe` builds an ICMP echo request (random 16-bit id per probe, seq = attempt, 32-byte payload, checksum computed) with source = the leased VPNIP and destination = the tunnel gateway `x.y.z.1`, and sends it over the `tun` data channel. It waits up to 300 ms for a matching echo reply (same id and seq) and retries until `ctx` expires; the controller passes `SetProbeTimeout`, default 5 s. Each send counts `probes_sent`, each answer `probes_ok` + `last_probe_rtt_ms`, a give-up counts `probes_failed`. The reply arrives from the real data plane: server `tun` → `RawServer` → TUN → kernel answers the gateway address → back through the same path. The probe therefore proves the full client→server→TUN→client path, not just that the PeerConnection is up.
3. **Controller states and stages.** `ConnectionState` gains `EndpointReachable`, `SessionEstablishing`, `Authenticated`, `DataPlaneOperational` (in that order, driven by `SessionConfig.OnStage` with `endpoint_reachable`, `session_establishing`, `authenticated`). `DataPlaneOperational` is set only after `Probe` returns successfully; on probe failure the session is closed, the local proxy is never exposed, the state becomes `Error` and `StatusSnapshot.Stage` is `probe_failed` with the error `data plane probe failed: ...`. Other failure stages: `connecting` (in flight), `endpoint_unreachable` (no endpoint could be dialled), `session_failed` (ICE/DTLS/auth failure), `auth_failed`, `data_plane_failed` (local setup failed: proxy start, system proxy, DNS, or TUN mode requested on a v2 profile — TUN mode is not implemented for WebRTC yet and fails cleanly with `data_plane_failed`). `SetTransport` accepts `tcp`, `wss`, `webrtc`; selecting `webrtc` with a v1 profile fails at `endpoint_unreachable` with "profile is not a upn://v2 WebRTC profile". On success the controller sets `ActiveTransport=webrtc`, `Endpoint` = `addr:port`, `ExitNode` (when the profile allows exit nodes), `LastRTTMs` and `LastProbeRTTMs`, starts `LocalProxy` bound to the session (`SetSession`), enables the system proxy and applies DNS for the session. Legacy transports still end in `DataPlaneOperational` without a probe (their connect already performs a real request/response); the probe is a WebRTC requirement in M3.
4. **`LocalProxy` on `s-N` streams.** `LocalProxy.SetSession(s)` switches `dialUpstream` to `session.OpenStream(ctx, target)` (wrapped in a `streamConn` `net.Conn` adapter with no-op deadlines); the legacy pool is used only when `session == nil`, and direct/bypass rules are unchanged. Half-close is mapped explicitly: when the client→upstream copy ends at EOF the proxy calls `CloseWrite()` on the stream (the server sends the half-close frame and the target sees EOF, so a response without `Content-Length` completes), an error calls `Reset()`; when the upstream→client copy ends the proxy calls `CloseWrite()` on the client TCP connection. DPI OOB mutation is skipped for stream connections. `streamConn` counts `txBytes` for the existing proxy stats.
5. **Reconnect loop.** After a successful connect the controller runs `watchWebRTCSession`: it waits on `Session.Done()`, then sets state `Reconnecting` (`stage=reconnecting`), clears `sessionVerified`, detaches the session from the proxy (`SetSession(nil)`) and closes it. It then redials with the previous `ResumeToken` and the next credential slot (`slot = (slot + 1) % webrtc.CredentialSlots`, starting at 0), waiting `0, 250 ms, 500 ms, 1 s, 2 s, 4 s` between attempts (4 s cap). A successful redial is probed like the first connect, swapped into `LocalProxy` with `SetSession(new)`, increments `reconnects`, refreshes token/endpoint/RTT/exit node, returns to `DataPlaneOperational` and re-arms the watcher. A `Disconnect` during the loop cancels it. Old session is always closed before the new one is dialled, so the slot is free again.
6. **`get_stats` and `StatsSnapshot`.** New IPC operation `get_stats` (no payload) returns `StatsSnapshot{State, Stage, Transport, ActiveTransport, ActiveProfileID, Endpoint, Reconnects, HasResumeToken, LastProbeRTTMs, SessionStartedAt, ProxyRxBytes, ProxyTxBytes, Session *transportiface.Stats}`. `transportiface.Stats` carries `transport, session_id, vpn_ip, session_age_ms, reconnects, tun_tx_frames/bytes/dropped, tun_rx_frames/bytes, streams_opened/failed, stream_bytes_up/down, dns_queries/failures, probes_sent/ok/failed, ctrl_pings/pongs, last_ctrl_rtt_ms, last_probe_rtt_ms`. The server's `pong` carries no sequence number, so the client counts any pong and measures the RTT from the matching ping timestamp. `import_profile` now accepts `{profile, uri, password}` (the URI is decrypted with `config.DecryptURI`); `set_dns` checks `IsOperational` instead of equality with the old single operational state; `list_profiles` reports `profile_format` (2 for v2).
7. **`upn://v2` profile format.** `URIPrefixV2 = "upn://v2/"`, `FormatVersionV2 = 2`, `ProtocolVersionV2 = "2"`. The signed payload (`V2ProfilePayload`: `protocol_version, profile_id, profile_name, issued_at, expires_at, server_endpoints[{transport:"webrtc-direct", address, port, dtls_fingerprint}], server_identity_ed25519, client_credentials{client_id, auth_token}, mtu, routing_policy, dns_defaults, vpn_addresses, signature`) is canonical compact JSON with `signature` omitted; `SignV2Profile` sets `server_identity_ed25519` from the Ed25519 key and signs those bytes; `VerifyV2Signature` checks them. `V2FingerprintSHA256` is sha-256 of the signing bytes. The envelope is the v1 Argon2id + XChaCha20-Poly1305 envelope with a distinct AAD `upn-config-v2|kdf|mem|iter|par|salt|aead|nonce` and the `upn://v2/` prefix, so v1 and v2 URIs cannot be confused. Validation: protocol version `"2"`, non-empty id/name, at least one endpoint, `transport == "webrtc-direct"`, IPv4 literal address, port 1–65535, `dtls_fingerprint` = `sha-256:` + 32 colon-separated hex bytes (`sha-256 ` space form accepted), 32-byte hex Ed25519 public key, client id + token, MTU 1100–1150, not expired. `ProfileFromV2` produces a `CanonicalProfile` with `ProfileFormat=2`, `AllowedTransports=["webrtc"]`, `ServerEndpoints=["addr:port"]`, `Metadata.FingerprintSHA256` and a `WebRTC` block; `CanonicalBytes` and `ValidateProfile` handle v2 profiles.
8. **Profile store pins the v2 server identity.** Importing a v2 profile whose `profile_id` already exists with a different `server_identity_ed25519` fails with `ErrIdentityChanged` (re-import of the same identity, e.g. rotated token/endpoint, is allowed). v1 profiles import exactly as before.
9. **CLI.** `upnd -import-profile <uri> [-profile-password <pw>]` (password also from `UPN_PROFILE_PASSWORD`) decrypts and stores the profile, logs `imported profile <id> (<name>) format=<n> endpoints=[...]` and exits 0. Product version stays `1.0`.
10. **Tests (this sandbox, Linux, 127.0.0.1).** `go test ./... -count=1` all packages ok; `go vet ./...` clean; `gofmt -l .` empty; `go test -race ./internal/webrtc/ ./internal/controller/ ./transport/ ./internal/ipc/ ./internal/config/ ./internal/profile/ ./cmd/upnd/` clean. New tests: `internal/config/upn_config_v2_test.go` (round trip, wrong password, tampering, envelope/prefix, validation, signing bytes stable across re-serialisation); `internal/profile/store_test.go` (v2 identity pin, v1 unchanged); `internal/webrtc/client_transport_test.go` (probe succeeds through data plane and counts, probe fails on silent data plane, `Done` fires when the server closes the session, `Transport.Connect` stages and adapter, next endpoint fallback, bad token rejected); `transport/session_proxy_test.go` (SOCKS5 + HTTP CONNECT + plain HTTP over session streams, upstream close without `Content-Length`, client half-close, stream open failure reported, no-session direct path still works); `internal/controller/webrtc_test.go`; `internal/ipc/stats_test.go`; `cmd/upnd/profile_import_test.go`. M3 exit criteria in-process: `TestWebRTCExitCriteriaProfileConnectProbeAndStreams` (0.28 s) — profile → Connect → state sequence `EndpointReachable → SessionEstablishing → Authenticated → DataPlaneOperational` → SOCKS5 GET and HTTP CONNECT GET to a local HTTP server through `s-N` streams with byte-exact body; `TestWebRTCHalfCloseResponseWithoutContentLength` (0.27 s) — target replies without `Content-Length` and closes; the proxy's `CloseWrite` lets the client read the whole body; `TestWebRTCHalfCloseClientRequest` — client half-closes after its request and still receives the response; `TestWebRTCReconnectAfterServerSessionKilled` (0.53 s) — server `ServerSession.Close()` → `Reconnecting` → new session on the next slot → `DataPlaneOperational` with `reconnects == 1` and the same lease; `TestWebRTCProbeFailureNeverOperational` (1.46 s) — silent data plane → state `Error`, `stage=probe_failed`, `probes_failed >= 1`, `DataPlaneOperational` never observed, no proxy address exposed; plus `TestWebRTCTransportRejectsV1Profile`, `TestWebRTCConnectCancelDuringProbe`, `TestWebRTCSetTransportAndStatsShape`.
11. **Real-daemon lab run.** `TestLabDaemonWebRTC` (env-gated by `UPN_WEBRTC_LAB_*`, skipped by default) against `upnd` from the branch on the lab config (`webrtc_port: 3478`, `mtu: 1100`, `allow_private_targets: true`, `lab-client`): profile → Connect → `DataPlaneOperational` in 266 ms (state sequence `Connecting → EndpointReachable → SessionEstablishing → Authenticated → DataPlaneOperational`, session id `195a052a...`, `vpn_ip=10.88.0.3`, endpoint `127.0.0.1:3478`), probe RTT 0.39 ms (`probes sent/ok/failed = 1/1/0`), `tun_tx/rx = 1 frame / 44 bytes` each way (the probe), SOCKS5 GET `/blob32m.bin` 33,554,432 bytes in 775 ms (41.3 MiB/s, sha-256 equal), HTTP CONNECT GET 33,554,432 bytes, counters after: `streams opened=2 failed=0 up=166 down=67,109,276`, `proxy rx=67,109,276 tx=166`, `reconnects=0`. `upnd -import-profile` with a generated v2 URI and `UPN_PROFILE_PASSWORD` exited 0 and logged `imported profile lab-v2-cli (Lab daemon (CLI)) format=2 endpoints=[127.0.0.1:3478]`, writing `upn/profiles.json`.
12. **Deviations and remaining items.** `transportiface` gained the wider `Session` surface noted in item 1. The legacy default transport is unchanged (`wss`), v1 profiles keep working on legacy transports, and v2 profiles are WebRTC-only (`AllowedTransports=["webrtc"]`). TUN mode is not implemented for v2 profiles (`data_plane_failed`); system-proxy + local SOCKS5/HTTP proxy is the supported path. The controller emits `state_changed` on every stage transition, so a subscriber can see `Authenticated` twice when the stage callback and the state transition coincide. Not covered yet: Rust/desktop and Android wiring (M4+), TUN mode, periodic background probe/keepalive beyond the connect probe and ctrl ping, real-network loss/latency (M6), Windows/Android.
