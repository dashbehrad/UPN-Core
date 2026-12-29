# Performance Baseline (pre-WebRTC)

This document replaces the earlier historical baseline note (which recorded the state before the 1.0 TLS transport changes and is no longer a current transport specification). It records what was **measured on 2026-12-29** for the two transports that exist at `main` @ `b668b77` (WSS and TCP/TLS, see [WEBRTC_MIGRATION_AUDIT.md](WEBRTC_MIGRATION_AUDIT.md)), so that the WebRTC `ctrl`/`tun` channels can be compared against a real starting point. Everything here is a loopback measurement on one Linux sandbox; the numbers are **ceilings of the sandbox, not predictions for a real network**.

## 1. Environment

| Item | Value |
|---|---|
| Host | Linux 6.18.38 aarch64, 2 vCPU, 24 GB RAM, container (cgroup v2) |
| Go | go1.27.3 linux/arm64 (`go.mod` declares `go 1.23`) |
| Code | `UPN-Core` @ `b668b77`, product version `1.0` |
| Server under test | `upnd` built from `core/go/cmd/upnd`, config: `ws_port 18443`, `tcp_tls_port 19443`, `quic_port`/`relay_port` unset, `allow_private_targets: true`, fresh self-signed cert, pin `base64(SHA-256(SPKI))` read from `server.pin` |
| Target | A tiny HTTP server on `127.0.0.1:18080` serving `/down` (32 MiB), `/up` (sink), `/rtt` (64-byte body); the tunnel client dials it as a target through the proxy |
| Client path | `LocalProxy` from `core/go/transport` (the real product code) with `SetTransportMode("wss"|"tcp")`, `SetUpstream`, `Start`; bench code calls the proxy with one HTTP `CONNECT` per measurement, so **each measurement is one fresh TCP+TLS (or WSS) connection to `upnd` + one UPN1 header + one target dial** |
| Auth | A 48-hex-char token in a temporary `clients.json` (`auth_token_sha256`), same format as the installer creates |
| Restart policy | `upnd` is restarted before each batch, because the server's per-IP limiter (20 connections/minute, `cmd/upnd/main.go:48-56`) closes later connections with `rate limited connection from 127.0.0.1` |
| Direct reference | The same harness without the proxy: loopback HTTP transfer of 32 MiB between two processes on the same host |

The bench harness lives outside the repository (temporary module with a `replace` to `core/go`) and was not committed; the only in-repo artifact that existed for it (`core/go/cmd/labtest`) was removed before this commit.

## 2. Results

### 2.1 Loopback reference (no tunnel)

| Direction | Run 1 | Run 2 | Run 3 |
|---|---|---|---|
| Download 32 MiB | 4.90 GB/s | 3.94 GB/s | 4.99 GB/s |
| Upload 32 MiB | ~2.5 GB/s (single earlier run, same harness) | | |

So loopback itself can move roughly 31–40 Gbit/s down; the tunnel numbers below are limited by the tunnel's userspace copy path, not by the sandbox's loopback.

### 2.2 Connect / authenticate (fresh TCP + TLS + UPN1 `-` request), 15 runs per transport, server restarted per batch

| Transport | n | min | median | mean | p95 | max | failures |
|---|---|---|---|---|---|---|---|
| WSS | 15 | 1.74 ms | **1.90 ms** | 2.37 ms | 2.57 ms | 8.06 ms | 0 |
| TCP/TLS | 15 | 1.58 ms | **1.66 ms** | 1.72 ms | 1.83 ms | 2.32 ms | 0 |

The spread is dominated by TLS handshake cost and scheduling; the WSS path adds the HTTP upgrade round trip on top. An earlier 3-run batch gave 1.87 ms (WSS) / 1.62 ms (TCP).

### 2.3 Throughput through the tunnel, 32 MiB × 5 per transport, fresh connection per run

| Direction | Transport | median | mean | min | max |
|---|---|---|---|---|---|
| Download | WSS | **4615 Mbit/s** | 4681 | 4518 | 4881 |
| Download | TCP/TLS | **4860 Mbit/s** | 4921 | 4769 | 5208 |
| Upload | WSS | **2486 Mbit/s** | 2425 | 2101 | 2564 |
| Upload | TCP/TLS | **2658 Mbit/s** | 2803 | 2305 | 3412 |

Upload is about half of download in both cases; the proxy's two `io.Copy` loops and the 96 KiB send buffer are the likely limit, and the same asymmetry appears in the direct loopback reference.

### 2.4 Time to open one proxied connection (proxy → `upnd` → target → `OK`), measured inside the throughput runs

| Transport | median | min | max |
|---|---|---|---|
| WSS (download runs) | 2.03 ms | 1.92 ms | 4.40 ms |
| TCP/TLS (download runs) | 2.07 ms | 1.82 ms | 3.87 ms |
| WSS (upload runs) | 2.08 ms | 2.00 ms | 4.10 ms |
| TCP/TLS (upload runs) | 2.02 ms | 1.76 ms | 4.03 ms |

### 2.5 Request RTT over one warm tunnel (20 × `GET /rtt`, 64-byte body, same connection)

| Transport | n | min | median | mean | p95 | max |
|---|---|---|---|---|---|---|
| WSS | 20 | 132 µs | **165 µs** | 206 µs | 365 µs | 782 µs |
| TCP/TLS | 20 | 142 µs | **160 µs** | 202 µs | 375 µs | 611 µs |

(Warm-up effects show up as the ~130 µs floor; a cold first request is closer to the connect numbers above.)

### 2.6 Four concurrent streams, 8 MiB each, one proxy connection per stream

| Transport | total bytes | elapsed | aggregate |
|---|---|---|---|
| WSS | 33,554,432 | 69 ms | **3867 Mbit/s** |
| TCP/TLS | 33,554,432 | 60 ms | **4498 Mbit/s** |

### 2.7 SOCKS5 path (the path the Windows desktop actually uses), 1 MiB download

| Transport | SOCKS5 setup | rate |
|---|---|---|
| WSS | 4.47 ms | 3883 Mbit/s |
| TCP/TLS | 3.89 ms | 3541 Mbit/s |

### 2.8 Public egress sanity check

Using the second lab instance (root `upnd`, `allow_private_targets: false`, WSS 8443 / TCP 9443) a request to `https://ipwho.is/` through the tunnel returned HTTP 200 in 71 ms (WSS) and 55 ms (TCP), with the sandbox egress IP `3.86.110.124`. This only proves the server's egress and NAT path work end to end from a real public target; it is a single sample and is not a throughput measurement.

## 3. What the numbers say for the migration

- **Handshake budget.** The current connect path (TCP + TLS 1.3 + HTTP upgrade + UPN1 auth) costs ~1.7–1.9 ms on loopback. A WebRTC session will cost more (ICE checks + DTLS handshake, typically several RTTs on a real network); the plan should therefore budget for a warm pool of pre-connected sessions and must not put the session handshake on the per-connection path.
- **Per-connection proxy overhead.** Opening a tunnel connection costs ~2 ms here, on top of the target's own connect. The WebRTC `s-N` streams multiplex inside one session, so this per-connection cost should disappear on the proxy path — a directly measurable improvement for the benchmark table.
- **Throughput reference rows.** The WSS/TCP medians in §2.3 are the numbers the WebRTC `tun` channel (over the SCTP data channel, unreliable/unordered) has to be compared against, with the caveat that SCTP-over-DTLS adds header and CPU cost and that the sandbox has only 2 vCPU.
- **No WSS-vs-TCP difference worth preserving.** On loopback the two transports differ by <10 % in throughput and <0.3 ms in connect. There is no performance argument for keeping both.

## 4. Limitations and what is Pending

These are honest gaps, not footnotes:

- **Only the UPN1 (TCP proxy) path was measured.** The UPN2 raw tunnel path (`servervpn.RawServer`, TUN + NAT + DNS proxy) is used only by Android and needs a TUN device; it was not exercised here. Server-side TUN/NAT overhead is **not** in these numbers.
- **Loopback only.** No loss, no added latency, no MTU limits, no congestion. Real-world throughput on a lossy path will be far lower and is where SCTP's congestion control matters (see the plan's risk section).
- **Windows and Android: Pending.** No measurement of the desktop app (System Proxy mode or TUN), the Rust terminal, or the Android `VpnService` path was possible in this Linux sandbox. Windows TUN mode cannot be measured because it is not implemented (`core/go/tunnel/tunnel.go:16-19`).
- **CPU, RAM and battery: Pending.** Not instrumented in this run; only wall-clock throughput is reported. A 2 vCPU container saturating at ~4.8 Gbit/s suggests the copy path is CPU-bound, but no CPU profile was taken.
- **No packet-loss or high-RTT runs** (no `tc netem` in this pass). These are needed before judging the WebRTC `tun` channel and are listed as a milestone in the plan.
- **Single sample sizes.** 5 throughput runs and 15–20 connect runs per transport; enough to see a median, not enough for tight confidence intervals. The p95 values are therefore indicative only.
- **Rate limiter interaction.** Batches had to restart `upnd` to get clean connect numbers; a client that reconnects quickly in production will hit the same 20/min per-IP limit, which is a real behaviour to keep in mind for reconnect storms (and for the WebRTC design, where a reconnect creates a new session).

## 5. Two findings from running the baseline

1. **The proxy does not half-close.** `LocalProxy.relay` (`core/go/transport/transport.go:401-417`) copies in both directions but never calls `CloseWrite` on the client connection when the upstream direction ends, and never closes the client. A response without `Content-Length` leaves the client waiting until the 15-minute idle timeout. The benchmark had to read exactly `Content-Length` bytes. This is a pre-existing bug in the shared path and is called out in the audit's root-cause plan (§10.4); the WebRTC stream channels must carry explicit `CLOSE`/`RESET` frames so half-close semantics survive.
2. **The per-IP limiter is strict for local testing.** `authAttemptsPerMinute = 20`, `authBurst = 20` (`cmd/upnd/main.go:48-56`, enforced in `handleAccepted`, `main.go:815-870`). Every measurement batch beyond 20 connections was refused with `rate limited connection from 127.0.0.1`. Any load test of the WebRTC path must account for this (use several source addresses or restart the server between batches, as done here).

## 6. Root-cause investigation plan for "connects but no data"

The full procedure, with the per-hop counter table (client TUN → client transport → server receive → server TUN → NAT → return path) and the decision walk ("stop at the first zero"), is in [WEBRTC_MIGRATION_AUDIT.md §10](WEBRTC_MIGRATION_AUDIT.md). It belongs next to this baseline because the counters it asks for are the same counters the benchmark harness should report: a "no data" failure is diagnosed by the same numbers that measure a working path. In short:

- Add monotonic per-session counters at each hop, exposed through `get_metrics`.
- Reproduce with a deterministic in-tunnel request (not a public IP service), snapshot before and after, and read the table top-down until the first zero.
- Do this on Windows (System Proxy), Windows TUN (once implemented) and Android before swapping the transport, and again on the WebRTC `tun` channel afterwards, so a post-migration failure can be attributed to a hop rather than to "WebRTC".
