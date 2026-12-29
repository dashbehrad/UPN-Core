# Performance Baseline (pre-WebRTC)

> **Historical.** The WSS/TCP numbers below were measured before the migration and the legacy transports were removed in M8. Current WebRTC numbers are in [WEBRTC_IMPLEMENTATION_PLAN.md](WEBRTC_IMPLEMENTATION_PLAN.md) §15–§22 and the M8 note at the end of this file.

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
- **No packet-loss or high-RTT runs in this pass** (no `tc netem` here). The M6 measurements in §7 cover the WebRTC data plane under emulated loss/latency with a userspace proxy; real `tc netem` and the legacy transports under impairment remain Pending (§7.2, §7.8).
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

## 7. M6: WebRTC `tun` and `s-N` under emulated loss and latency

Measured on **2026-12-30** on the same sandbox as §1 (`UPN-Core` on `webrtc/migration` at `c2752a7` plus the M6 changes). This is the measurement part of M6: the WebRTC data plane at 0/1/3 % loss and 0/50/150 ms RTT next to the §2 baseline, and the resume timings around the 30 s grace. Raw log lines: `/tmp/m6-bench-full.log` (full matrix) and `/tmp/m6-bench-lossy2.log` (second pass); the harness and the proxy are committed (`core/go/internal/webrtc/bench_test.go`, `core/go/internal/netem/`).

### 7.1 Method

- **Harness:** `TestImpairmentBench` in `core/go/internal/webrtc/bench_test.go` (skipped unless `UPN_WEBRTC_BENCH=1`). An in-process listener in spike mode (`DataPlane: nil`: no TUN device, no NAT), MTU 1100, resume grace off, and a raw TCP target that answers a 5-byte request (`'D'` + length → sends N bytes and half-closes; `'U'` + length → reads N bytes and answers 1 byte).
- **One run** = fresh listener + fresh impairment + `Dial` (`connect`) → `tun` down 512 KiB (server → client, 1024-byte messages through `ServerSession.SendTun`, waiting out `ErrBackpressure`) → `tun` up 512 KiB (client → server, `Session.SendTun`) → `s-N` stream down 2 MiB → `s-N` stream up 2 MiB (`Session.OpenStream`). 45 s deadline per transfer.
- **Rates:** `tun` = bytes received / (first send → last arrival), without the 1 s quiet-drain wait; `s-N` = bytes / total transfer time. `connect` = `Dial` until AUTH_OK and the probe.
- **Knobs:** `UPN_WEBRTC_BENCH_TUN_KIB`, `UPN_WEBRTC_BENCH_STREAM_KIB`, `UPN_WEBRTC_BENCH_DEADLINE`, `UPN_WEBRTC_BENCH_RUNS`, `UPN_WEBRTC_BENCH_ONLY=loss:rtt,...` (e.g. `3:150`), and `UPN_WEBRTC_BENCH_NETEM=1` to skip the in-process proxy and dial the listener directly when a real `tc netem` qdisc provides the impairment.

### 7.2 No `tc netem` in this sandbox — what was used instead

`sudo tc qdisc add dev lo root handle 1:0 netem loss 1%` fails with `Error: Specified qdisc kind is unknown.` The kernel (6.18.38 aarch64) is built with `# CONFIG_NET_SCH_NETEM is not set` (only `CONFIG_NET_SCH_FIFO=y`) and `# CONFIG_MODULES is not set`, so the qdisc cannot be added or loaded at runtime. The same kernel lacks `# CONFIG_NETFILTER_XT_TARGET_TCPMSS` and `# CONFIG_NF_TABLES_IPV6` (see the plan §20 for how the server hardening deals with that).

`core/go/internal/netem` stands in for netem: a userspace UDP4 proxy (test-only, standard library only) that sits between the client and the server listener. Every datagram is delayed by `Delay` and dropped with probability `Loss`, **independently in each direction**; the server learns the proxy's ephemeral socket as the client's peer-reflexive candidate, so replies traverse the proxy too. That is the same per-datagram model as `netem delay D loss P%` applied to both ends of the path, without queues or a bandwidth limit. The proxy counts datagrams per direction; those counters are in the raw log lines and include STUN/DTLS/SCTP control traffic, not only payload. It also has a freeze switch (drop everything, forward nothing) used by the stall tests in §7.7.

The `tc` equivalent on a host where netem works (VM/VPS, client and server on one host, both directions impaired by the qdisc on `lo`):

```sh
# matrix: loss ∈ {0%, 1%, 3%} × RTT ∈ {0, 50, 150} ms; one-way delay = RTT/2
sudo tc qdisc add dev lo root handle 1:0 netem delay 75ms loss 3%     # 150 ms RTT, 3 % loss
tc -s qdisc show dev lo                                               # check drops / delay
cd core/go && UPN_WEBRTC_BENCH=1 UPN_WEBRTC_BENCH_NETEM=1 \
  UPN_WEBRTC_BENCH_TUN_KIB=512 UPN_WEBRTC_BENCH_STREAM_KIB=2048 \
  UPN_WEBRTC_BENCH_ONLY="3:150" go test -count=1 -run TestImpairmentBench ./internal/webrtc -v
sudo tc qdisc change dev lo root netem delay 25ms loss 1%             # next condition
sudo tc qdisc del dev lo root                                         # cleanup
```

For a two-namespace topology (veth pair, one qdisc per direction) put `netem delay <RTT/2> loss <P>%` on the client's veth (client → server) and on the server's veth (server → client):

```sh
ip netns add cli; ip netns add srv
ip link add veth-c type veth peer name veth-s
ip link set veth-c netns cli; ip link set veth-s netns srv
ip -n cli addr add 10.9.0.1/24 dev veth-c; ip -n srv addr add 10.9.0.2/24 dev veth-s
ip -n cli link set veth-c up; ip -n srv link set veth-s up
ip netns exec cli tc qdisc add dev veth-c root netem delay 75ms loss 3%   # client -> server
ip netns exec srv tc qdisc add dev veth-s root netem delay 75ms loss 3%   # server -> client
```

That topology is for lab-daemon runs (`TestLabDaemon*`), which can bind to those addresses; the in-process bench binds 127.0.0.1 and therefore needs the `lo` form.

### 7.3 Full matrix — 0/1/3 % loss × 0/50/150 ms RTT (one run each)

| Loss | RTT | connect | `tun` down | `tun` up | `s-N` down (2 MiB) | `s-N` up (2 MiB) |
|---|---|---|---|---|---|---|
| 0 % | 0 ms | 257 ms | 237.8 Mbit/s | 304.9 Mbit/s | 352.1 Mbit/s (48 ms) | 341.9 Mbit/s (49 ms) |
| 0 % | 50 ms | 612 ms | 10.80 | 10.70 | 78.24 (214 ms) | 79.72 (210 ms) |
| 0 % | 150 ms | 1.416 s | 3.69 | 3.68 | 27.46 (611 ms) | 27.34 (614 ms) |
| 1 % | 0 ms | 256 ms | 265.4 (516,096 B) | 272.0 (520,192 B) | 280.4 (60 ms) | 264.3 (63 ms) |
| 1 % | 50 ms | 613 ms | 10.49 (515,072 B) | 9.34 (521,216 B) | 3.23 (5.194 s) | 4.12 (4.072 s) |
| 1 % | 150 ms | 1.417 s | 3.63 (518,144 B) | 3.21 (519,168 B) | 1.35 (12.448 s) | 1.28 (13.061 s) |
| 3 % | 0 ms | 256 ms | 273.9 (501,760 B) | 246.7 (510,976 B) | 64.29 (261 ms) | 15.95 (1.052 s) |
| 3 % | 50 ms | 613 ms | 9.05 (503,808 B) | 9.15 (509,952 B) | 5.10 (3.289 s) | 1.80 (9.316 s) |
| 3 % | 150 ms | 1.421 s | 2.77 (500,736 B) | 3.11 (501,760 B) | 0.72 (23.454 s) | 0.64 (26.178 s) |

All 36 transfers finished inside the 45 s deadline with no errors. `tun` values are Mbit/s of payload received; the bytes in parentheses are received / sent (sent is always 524,288 B = 512 KiB of 1024-byte messages; at 0 % loss the received column is 524,288 B in all four directions). `s-N` values are Mbit/s with the transfer time for 2 MiB.

What `tun` delivered (unreliable, no retransmit — loss stays lost):

| Loss | `tun` delivered down / up |
|---|---|
| 0 % | 100 % / 100 % |
| 1 % | 98.4–98.8 % / 99.0–99.4 % |
| 3 % | 95.5–96.1 % / 95.7–97.5 % |

### 7.4 Second pass on the lossy conditions (2 runs each)

| Condition | run | connect | `tun` down | `tun` up | `s-N` down | `s-N` up |
|---|---|---|---|---|---|---|
| 1 % / 50 ms | 1 | 614 ms | 9.41 | 9.31 | 3.39 (4.949 s) | 4.45 (3.771 s) |
| 1 % / 50 ms | 2 | 613 ms | 10.53 | 10.61 | 4.40 (3.814 s) | 3.33 (5.045 s) |
| 1 % / 150 ms | 1 | 1.418 s | 3.61 | 3.66 | 1.57 (10.695 s) | 1.21 (13.827 s) |
| 1 % / 150 ms | 2 | 1.417 s | 3.64 | 3.23 | 1.47 (11.387 s) | 0.84 (20.024 s) |
| 3 % / 50 ms | 1 | 1.612 s | 9.09 | 8.20 | 2.23 (7.535 s) | 2.33 (7.209 s) |
| 3 % / 50 ms | 2 | 1.518 s | 9.30 | 9.43 | 1.54 (10.916 s) | 1.06 (15.857 s) |
| 3 % / 150 ms | 1 | 1.671 s | 3.10 | 2.82 | 0.83 (20.226 s) | 0.64 (26.116 s) |
| 3 % / 150 ms | 2 | 1.417 s | 3.18 | 3.59 | 0.67 (25.022 s) | 0.56 (30.038 s) |

`tun` repeats within about 10 %. `s-N` swings by up to 2× between runs (retransmission-timeout timing, §7.6). At 3 % loss `connect` itself sometimes takes 1.5–1.7 s at 50 ms RTT (ICE/DTLS retransmits) against 613 ms at 1 %.

### 7.5 Against the §2 baseline

| Metric | Baseline, legacy WSS / TCP (loopback, §2) | WebRTC 0 % / 0 ms | WebRTC 1 % / 50 ms | WebRTC 3 % / 150 ms |
|---|---|---|---|---|
| connect (fresh) | 1.90 / 1.66 ms median | 257 ms | 613 ms | 1.421 s |
| download | 4615 / 4860 Mbit/s (32 MiB per fresh connection) | 237.8 (`tun`) / 352.1 (`s-N`) | 10.49 / 3.23 | 2.77 / 0.72 |
| upload | 2486 / 2658 Mbit/s | 304.9 (`tun`) / 341.9 (`s-N`) | 9.34 / 4.12 | 3.11 / 0.64 |

Read this as a shape, not a like-for-like benchmark: the baseline rows are 32 MiB per fresh TCP connection through `LocalProxy` with TCP congestion control on a clean loopback; the WebRTC rows are 512 KiB (`tun`, unreliable SCTP) and 2 MiB (`s-N`, reliable ordered SCTP) inside one session against the in-process spike listener on a 2 vCPU box. On a clean path the WebRTC data plane is roughly 13–19× slower than the legacy transports here (SCTP over DTLS, 1024-byte messages, slow start on small transfers, CPU-bound copy); the connect gap is not a network effect: 257 ms on loopback is ICE + DTLS + AUTH + probe.

`connect` fits **≈ 257 ms + 7.5 × RTT** (257 ms at 0 ms RTT, 612 ms at 50 ms, 1.416 s at 150 ms). That is the number behind the warm-pool point in §3: one handshake on a 50 ms path is ~0.6 s and on a 150 ms path ~1.4 s, so a reconnect is visible to the user and resuming within the grace is worth it.

For reference, the real-daemon TUN lab run after M6 (`TestLabDaemonTUN`, real `upnd`, client and HTTP target in network namespaces, 32 MiB over the `tun` channel, loopback, no impairment) moved 33,554,432 B in 1.207–1.344 s (23.8–26.5 MiB/s ≈ 200–222 Mbit/s) with connect 265–419 ms. Same order as the in-process `tun` numbers, so the TUN + NAT path adds no large penalty on loopback.

### 7.6 What the numbers say

- **`tun` (unreliable, unordered, no retransmit) degrades gracefully.** Delivery stays at 98–99 % at 1 % loss and 95–97 % at 3 %; goodput is 10.8 Mbit/s at 50 ms RTT and 3.7 at 150 ms with no loss, and loss barely moves it (9.05 at 3 %/50 ms, 2.77 at 3 %/150 ms). Those clean-path figures are the SCTP congestion window and backpressure limit for 1024-byte messages, not the link. TCP running over this channel retransmits lost packets itself, so TCP throughput in TUN mode should track the delivered rate minus retransmits.
- **`s-N` (reliable, ordered) collapses when loss meets RTT:** 78 Mbit/s at 0 %/50 ms → 3.2–4.4 at 1 %/50 ms → 0.64–0.72 at 3 %/150 ms (a 2 MiB transfer takes 23–30 s). At 0 %/150 ms the same stream still does 27 Mbit/s, so it is loss, not latency: SCTP retransmission timeouts with a 1 s minimum RTO, where each lost packet can stall the window for about a second. This confirms the "SCTP throughput on lossy links" risk from the architecture review for the System Proxy (`s-N`) path. TUN mode does not have this problem, which is an argument to make TUN mode the primary mode on desktop for `upn://v2` profiles (plan §20).
- **A single RTO stall dominates short transfers.** The pilot run (256 KiB) at 3 %/0 ms took 4.211 s (0.50 Mbit/s) for `s-N` up against 1.052 s (15.95 Mbit/s) in the full run. Treat single `s-N` numbers at 3 % loss as order-of-magnitude.
- **Connect cost** ≈ 257 ms + 7.5 RTT (§7.5).

### 7.7 Stall and resume timings (ICE timeouts, 30 s resume grace)

Measured by `internal/webrtc/stall_test.go` and `internal/webrtc/resume_test.go` (in-process listener and client through the `internal/netem` proxy, whose freeze switch drops every datagram in both directions). Defaults (`DefaultTimeouts()`): keepalive 10 s, ICE disconnected 25 s, failed 30 s.

| Scenario | Measured |
|---|---|
| 400 ms freeze, shortened timeouts (keepalive 150 ms, disconnect 1 s, failed 1.5 s) | session survives (no `Done`), data flows again after unfreeze |
| freeze longer than the disconnect timeout, shortened timeouts | `Session.Done()` fires 1.049 s after the freeze (= disconnect timeout 1 s); unfreeze + redial with the resume token on the next slot inside the grace → same lease, `resume_hits` = 1, token rotated, data flows |
| **default timeouts, freeze** (`UPN_WEBRTC_STALL=1`) | `Done()` **26.154 s** after the freeze (ICE disconnected 25 s); redial with the resume token → same lease `10.88.0.10`, dial 257 ms, lease usable again **26.462 s** after the freeze, `resume_hits` = 1 |
| **resume within 30 s** (`UPN_WEBRTC_RESUME_30S=1`) | session closed, redial 2.26 s later with the resume token → same lease `10.88.0.10`, new token, dial 257 ms |
| **resume after 30 s** | grace expired **30.01 s** after the close (`resume_expired` = 1, lease released); redial 30.52 s after the close → new lease `10.88.0.11`, `resume_misses` = 1, dial 256 ms |
| grace expiry while another client takes the lease (1.5 s grace, fast test) | the other client got `10.88.0.10`; the late resumer got a new lease, `resume_misses` = 1, `resume_expired` = 1, data flows |

So a stall is detected at ~26 s (keepalive 10 s + ICE disconnected 25 s), the client then has 30 s from the close to resume the same lease, and after the grace the lease is released and a late resume gets a new address. The resume after a stall is a **new** PeerConnection that keeps the IP: in-tunnel TCP connections (TUN mode) do not survive it.

### 7.8 Limitations

- Single runs for the full matrix, two for the lossy conditions, in-process listener on a 2 vCPU sandbox: a shape, not a confidence interval.
- The impairment is i.i.d. per datagram with no bandwidth limit and no queueing, so it measures loss/latency sensitivity, not congestion response. A re-run on a netem-capable host is Pending (§7.2).
- The legacy WSS/TCP transports were **not** measured under the same impairment: they are TCP and need a real qdisc, which this kernel lacks; the comparison in §7.5 is clean-path only. Pending on a netem-capable host.
- Windows, Android and real mobile networks: Pending (no device or network here).
- `connect` includes the in-tunnel probe (spike data plane), like the controller's connect time, not a bare ICE handshake.

## 8. M7: endpoint failover timings (lab)

Real `upnd` built from `webrtc/migration` (default build, root, lab config `webrtc_port: 3478`, `webrtc_alt_ports: [8443, 2053]`), client `TestLabDaemonWebRTC` on the same host with a profile listing all three endpoints (`UPN_WEBRTC_LAB_ALT_PORTS=8443,2053`), HTTP target `192.168.77.1:18081` serving a 32 MiB file. Filtering is an `nft` rule (`table ip m7drop`, input hook, `udp dport 3478 counter drop`) — a silent drop like an ISP filter, not a closed port.

| Scenario | Connect → `DataPlaneOperational` | Endpoint used | SOCKS5 `GET /blob32m.bin` | Notes |
|---|---|---|---|---|
| primary 3478 open | 408 ms | `192.168.77.254:3478` | 33,554,432 B in 775 ms (41.3 MiB/s), sha-256 equal | alternate endpoints never dialled |
| UDP 3478 dropped | 2.26 s | `192.168.77.254:8443` | 33,554,432 B in 1.74 s (18.4 MiB/s), sha-256 equal | 40 packets / 6,400 B dropped by the rule (STUN retransmits); cost = 2 s stagger + 0.26 s session |
| UDP 3478 dropped, client built `-tags covertdtls` with `UPN_WEBRTC_DTLS_MIMICRY=1` | 2.27 s | `:8443` | 33,554,432 B in 733 ms (43.7 MiB/s), sha-256 equal | mimicked ClientHello, same server |

In-process (loopback, `endpoint_race_test.go`): a filtered primary plus a live alternate with a 250 ms stagger connects in 507 ms (slot 1); an open primary wins in 257 ms with the alternate never dialled; two filtered endpoints fail with `all 2 endpoint(s) failed` after the 1.5 s attempt timeout (903 ms: the auth timeout fired first).

These are single runs on a 2 vCPU sandbox with a loopback-class path; the 18.4 MiB/s row is noise (the next run on the same path measured 43.7 MiB/s). Real-network failover (ISP filtering, RTT) is Pending.

## 9. M8 note — legacy transports removed

M8 deleted the WSS/TCP/TLS listeners and client transports whose numbers are recorded above, so the tables in this document are a historical baseline, not a description of the current product. Current WebRTC numbers (loopback, impairment, real-daemon TUN and System Proxy lab runs) are in [WEBRTC_IMPLEMENTATION_PLAN.md](WEBRTC_IMPLEMENTATION_PLAN.md) §15–§22. In the M8 lab run against the WebRTC-only daemon: `TestLabDaemonWebRTC` (non-root, automatic fallback to System Proxy) reached `DataPlaneOperational` in 418.6 ms and fetched the 32 MiB blob over SOCKS5 at 44.6 MiB/s (sha-256 equal); `TestLabDaemonTUN` (real TUN adapter, `transport=webrtc_tun`) reached `DataPlaneOperational` in 368.5 ms and fetched the same blob through the TUN at 25.3 MiB/s (sha-256 equal), ICMP echo through TUN 426 µs. Windows, Android and real-network measurements remain Pending.

