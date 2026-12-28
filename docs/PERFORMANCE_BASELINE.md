# Historical baseline — recorded before the 1.0.1 TLS transport changes; the plaintext-path descriptions and measurements below are not a current transport specification.

# Performance Baseline

Recorded before networking changes on 2026-12-28 (branch `stabilization/audit-fixes`, base commit `982b8eb`).

## Working path preserved (owner-confirmed fast configuration)
- Desktop: System Proxy mode. Local SOCKS5/HTTP proxy (`127.0.0.1`) → plain TCP to `upnd` → UPN1 relay (`io.Copy` both directions, 512-slot per-client send channel for UPN2).
- No packet-processing code in the UPN1 relay was modified. No encryption, framing, buffer, or copy semantics were changed. `io.Copy` relay and the Android 32 KiB packet loop are untouched in their hot paths.

## Baseline automated checks (before changes)
Environment: Amazon Linux 2023 sandbox, Go 1.23.4, 4 vCPU.

```
$ go vet ./...            # exit 0
$ go test ./...
ok  github.com/upn-network/upn/core/go/internal/config        0.653s
ok  github.com/upn-network/upn/core/go/internal/ipc           0.024s
ok  github.com/upn-network/upn/core/go/internal/servervpn     0.160s
```
Only those three packages had tests at baseline (no transport, controller, dns, sysproxy, netpolicy tests existed).

## Changes with a potential performance effect
1. `upnd` UPN2 packet loop: added source-address check plus destination policy check per client packet (`RawServer.acceptsClientPacket`). Single map/prefix comparison, no allocation.
2. `upnd` UPN1 forwarding: added one policy resolve + check per **connection** (not per packet). Hostname targets are resolved by the server and the checked IP is dialed; previously the dialer resolved the name anyway, so resolver work is not doubled for hostnames. IP-literal targets previously did no resolution; they now incur only an in-memory parse.
3. Client connect: added one authenticated UPN1 control handshake (`UPN1 … -`, one TCP connection + one line round trip) after the existing TCP reachability probe. This happens once per connect, not on the data path.
4. Android live DNS update: interface is re-established with new DNS servers, and a real DNS query is sent through the tunnel for verification; this costs at most ~5 s only when the user changes DNS while connected, not on connect or per packet. Initial connect does not run the verification query (the handshake already proves the tunnel).
5. Android per-packet path: unchanged except an IPv6 packet check (existing version-nibble check already dropped IPv6) and a volatile `FileDescriptor` read plus `tunnelOut` read per packet.

## Microbenchmark (policy hot path, after change)
```
$ go test ./internal/netpolicy/ -run '^$' -bench . -benchmem -count=3
BenchmarkStrictPolicyAllowsAddr-4   13048653   93.65 ns/op   0 B/op   0 allocs/op
BenchmarkStrictPolicyAllowsAddr-4   13247749   93.61 ns/op   0 B/op   0 allocs/op
BenchmarkStrictPolicyAllowsAddr-4   12714230   92.99 ns/op   0 B/op   0 allocs/op
```
At 90,000 packets/s (≈1 Gbit/s of 1380-byte packets) this is ~8.4 ms of CPU per second (~0.8 % of one core), zero allocations, on a 2.9 GHz Xeon sandbox. The owner's VPN traffic is expected to be latency-bound by the network path, not this check; still, real throughput must be re-measured on the owner's server.

## Not measured (requires real hardware/network)
- End-to-end download/upload throughput, RTT, jitter, packet loss, CPU and memory of `upnd`/desktop/Android.
- Reconnect and connection-establishment time (expected +1 RTT for session verification on new servers).
- Windows registry restore timings.

## Post-change test/benchmark comparisons
See `docs/STABILIZATION_REPORT.md` for the full command log. Go race suite, Rust workspace tests, clippy/fmt and Android unit tests were run after the changes; the only intentional hot-path addition is quantified above.
