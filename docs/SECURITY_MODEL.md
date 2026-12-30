# UPN Security Model

This document describes the 1.0 WebRTC-only behavior. It supersedes earlier pinned-TLS descriptions in this repository.

## Trust anchors and server identity

At first server start, `upnd` generates and persists, under `/etc/upn/certs` (mode 0770, owned by `root:upn`):

- an Ed25519 identity key (`identity_ed25519.key`, mode 0600) whose public key signs every `upn://v2` profile;
- a DTLS certificate/key (`webrtc_dtls_cert.pem`, `webrtc_dtls_key.pem`) whose SHA-256 fingerprint is pinned in each profile's `server_endpoints[].dtls_fingerprint`;
- the pin file `webrtc.pin`, which the setup wizard reads to build profiles.

Normal restarts reuse this material. No legacy TLS certificate or `/etc/upn/certs/server.pin` is generated anymore.

An issued `upn://v2/...` profile is an Argon2id + XChaCha20-Poly1305 envelope (AAD prefix `upn-config-v2`) around a payload carrying the server endpoints (IPv4 literal, UDP port, DTLS fingerprint), the server's Ed25519 public key, the client's `client_id` and `auth_token`, the MTU, routing/DNS/VPN settings and an Ed25519 signature over the payload. Importers verify the signature against the embedded key and reject a profile whose endpoints, fingerprint or credentials were altered. Profiles and their passwords must be delivered through a trusted channel: whoever holds a profile can connect as that client until it is revoked.

## Session setup and authentication

The tunnel is a WebRTC peer connection (DTLS 1.2 over UDP, SCTP data channels). The client synthesizes the server's SDP from the profile and pins the server certificate through the `a=fingerprint` line, so a man-in-the-middle presenting another certificate fails the DTLS handshake before any channel exists.

The client never sends its auth token. Both sides derive the four ICE credentials (server and client ufrag/password) from the token with HMAC-SHA256 over the current 60-second time window; the server accepts the previous, current and next window (`w-1..w+1`, covering ±60 s clock skew, credentials valid at most 180 s). The ICE ufrag and password are raw random bytes in base64url (24 and 64 characters) with no fixed prefix or marker. The server's UDP listener resolves the server ufrag from the first STUN binding request's `USERNAME` against the active, non-revoked client records, verifies the request's `MESSAGE-INTEGRITY` against the derived password, and creates the PeerConnection only when both match; unmatched, revoked, rate-limited or badly authenticated packets are dropped silently (integrity failures are counted as `stun_integrity`). The server's answer is never sent as SDP: its STUN response carries `MESSAGE-INTEGRITY` keyed by the derived password.

After DTLS and SCTP are up, the client opens the `ctrl` channel and sends `AUTH` containing `client_id`, `session_id`, the SHA-256 fingerprint of the certificate it presented, the fingerprint it saw from the server, a timestamp and an HMAC over these fields keyed by `K = SHA-256("upn-cred-v2|" || auth_token)`. The server checks that the `client_id` matches the record the ufrag resolved to, the timestamp is within 60 s, the server fingerprint equals its own DTLS certificate's, the client fingerprint equals the certificate actually seen in the DTLS handshake, the MAC is valid, and the record is not revoked. Only then does it create the session and attach the client to the data plane (`AUTH_OK`); **no `tun` packet, `dns` query or `s-N` stream is accepted before `AUTH_OK`**, and an unauthenticated PeerConnection is closed after 10 s. A session accepts exactly one `ctrl` channel (the one that carries `AUTH`) and one `tun` channel, and any binary frame on `ctrl` before `AUTH_OK` is ignored and counted. `AUTH_OK` reports the tunnel gateway from the data plane, so the client uses the address the server actually serves.

The `ctrl` AUTH binds the client certificate to the session, which is why the server may skip pion's SDP fingerprint check for the synthetic remote description without weakening the session.

## Revocation and rotation

Revocation is immediate for new sessions: removing a record or setting `"revoked": true` in `clients.json` removes its ufrags from the listener map on the next reload, so new STUN requests are dropped; the same reload closes the client's live sessions and `AUTH` re-checks revocation after it claims the channel. A profile past `expires_at` is refused at `AUTH`.

One client may hold at most 4 live sessions on the server (`MaxSessionsPerClient`, default 4); a fifth evicts the oldest session of that client. A rejected or failed new session never evicts an existing one. The listener state (resume tokens, counters, sessions) is shared by every UDP port of the daemon, so a resume token stays valid when the client reconnects on an alternate port. Concurrent server work is bounded to 256 streams and 64 in-flight DNS queries, with 8 DNS queries per client.

Client credential rotation: enroll a replacement with `add-client`, deliver the new profile securely, confirm it works, then revoke the old client. Server identity rotation changes the Ed25519 key and DTLS certificate and therefore the fingerprint in every profile; existing profiles fail closed after such a change, so create and distribute new profiles before rotating. A profile may carry several endpoints (primary port and alternates) with the same fingerprint.

## What this model does and does not protect

When the profile is trustworthy, the pinned DTLS session protects the client-server connection from passive observation and in-transit modification and detects a substituted server certificate. The token-derived credentials bound replay and let the server refuse sessions for unknown or revoked clients without storing the token in the clear. Forward secrecy comes from DTLS (ECDHE), not from the pin.

The model does not hide traffic from either endpoint, does not secure a compromised endpoint, does not hide traffic shape or sizes (no padding), and does not prevent an authorized client from using the service within server policy. DTLS ClientHello mimicry is always compiled in and on by default (`auto`: a random captured Chrome or Firefox DTLS 1.2 hello per session; profiles `chrome`, `firefox`, `off`; `UPN_DTLS_CLIENTHELLO` sets the default and the legacy `UPN_WEBRTC_DTLS_MIMICRY=0` turns it off); it changes only the client's first ClientHello and does not mimic the server's flight or hide STUN. There is no TCP fallback: if UDP is blocked, the tunnel does not connect.

Client identity is a bearer token inside the DTLS session; mutual client public-key authentication is not implemented.

## Android profile storage

Android verifies the profile signature and pinned fingerprint on import through the gomobile-bound Go core and fails closed otherwise. The profile is held as app configuration; this is not a hardware-backed trust store or a remote update channel. Protect device access and profile exports accordingly, and re-import a profile issued by the server when the server identity changes.

## Server service account and file ownership

`upn-server` runs as `User=upn Group=upn` under `DevicePolicy=closed`. The installer and the setup wizard give `/etc/upn` and everything in it to `root:upn`: directories are `0750`, files `0640`, and `/etc/upn/certs` is `0770` because `upnd` generates its WebRTC identity, DTLS key/certificate and pin there as the `upn` user. Files left as `root:root` cannot be read by the service account, which leaves the tunnel listener down.

The unit allows the TUN device by path and major:minor (`DeviceAllow=/dev/net/tun rw` and `DeviceAllow=/dev/char/10:200 rw`) and loads the `tun` module through `modprobe@tun.service`. Device group names (`DeviceAllow=char-...`) are resolved against `/proc/devices`, which does not list misc devices such as tun, so such an entry is dropped and the open fails with EPERM.

## In-tunnel DNS

`upnd` answers DNS inside the tunnel itself. The handshake reply advertises the tunnel gateway address (`10.88.0.1`, the first address of the tunnel subnet) as the DNS server instead of an external resolver, so the client sends its queries through the encrypted tunnel rather than relying on carrier or local DNS, which can be filtered or hijacked. The daemon validates that each packet is a DNS query to the gateway from the client's assigned address, answers IPv6 (`AAAA`) queries with an empty `NOERROR` response because the tunnel is IPv4-only, and forwards the rest to the public upstream resolvers configured on the server (`dns_resolvers` in `/etc/upn/server.json`, default `9.9.9.9` then `1.1.1.1`; `9.9.9.9` and `1.1.1.1` are appended as fallbacks when fewer than two usable resolvers are configured). Each upstream is tried over UDP, then TCP if the answer is truncated or UDP fails, and finally over DNS-over-HTTPS (Quad9, Cloudflare and Google) when the server's own resolver is unreachable. Replies are capped at the client's EDNS buffer size (at most 1232 bytes, and at most the tunnel MTU minus 28 bytes with a floor of 512 for UDP) and truncated answers are returned with the TC bit set. A reply is accepted only when its transaction ID, QR bit and question section (name case-insensitively, type, class) match the query; stray datagrams are skipped until the deadline. DNS interception applies to UDP and TCP port 53 addressed to the gateway address. When the in-tunnel DNS proxy runs, `upnd` also listens on TCP port 53 on the gateway address and writes the accepted connection's packets to the TUN device; the firewall accepts that port only on the tunnel interface for the gateway address. Without that listener, TCP port 53 to the gateway is dropped so it cannot leak to the host. One more packet type is answered by the host itself: an ICMP echo request (type 8, code 0) from the client's lease to the gateway address is written to the TUN device ahead of the egress policy, and the kernel answers it from the gateway. That echo is the client's in-tunnel data-plane probe (it is how the client proves the whole data plane before reporting `DataPlaneOperational`), so it must work under the strict default policy of a wizard-installed server, which denies every private destination including the gateway. Only that type and code to the gateway is exempt: other ICMP types to the gateway, ICMP to any other private address, and all other traffic to the gateway stay under the policy, and the source address must still equal the client's lease. The firewall accepts ICMP echo requests to the gateway only on the tunnel interface (INPUT rule scoped to interface, gateway address and `echo-request`; nft table `ip upn_icmp`), next to the TCP DNS input rule. Every other packet, including traffic to private, loopback or link-local destinations, is still subject to the egress policy and is dropped: the policy is deny-by-default and its explicit deny list (loopback, link-local, the server's own addresses and its public endpoint) wins over any allow rule. The server's forward rules are scoped to the tunnel interface and subnet with connection tracking (`ESTABLISHED,RELATED`). On the tunnel interface the server installs an IPv6 guard (drops IPv6 tunnel traffic) and clamps TCP MSS to the tunnel MTU.

## Kill switch

There is no firewall kill switch. `get_status` reports `kill_switch: false` on every platform. On Windows, TUN mode fails closed through its routes: traffic goes into the tunnel or is dropped, and the IPv6 firewall rule and NRPT rule are removed when the tunnel closes. On Android the app keeps the VPN interface up when the 10 s no-traffic guard fires (it marks the data path failed and shows "UPN: no traffic from the server" instead of tearing the interface down), and every fatal error message points the user to Android's own "Block connections without VPN" setting, which is the system kill switch. On Linux, TUN mode installs catch-all `/1` route halves (with unreachable IPv6 halves) and restores everything on close, and System Proxy mode reports `system_proxy_unsupported` and keeps only the local proxy.

## Local control surface (IPC)

The privileged core (`upnd`, or the desktop core) is controlled over a local IPC channel:

- **Unix:** a socket (mode `0600`) in a directory only the user can enter (mode `0700`), plus a random token file (mode `0600`) read by the client. Every request carries the token; it is compared in constant time.
- **Windows named pipe:** every instance is created with `PIPE_REJECT_REMOTE_CLIENTS` and the first instance with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so another process cannot pre-create the pipe name and accept the client's token.
- **Windows loopback TCP (fallback when the desktop app runs unelevated and the daemon is elevated):** the listener binds `127.0.0.1` on an ephemeral port and writes it to `ipc-port` in the user's `%LOCALAPPDATA%\UPN` directory (or the temp directory). A TCP connection alone proves nothing, so the server speaks first: `{"upn_ipc_hello":1,"nonce":"<64 hex>"}`; the client answers `{"upn_ipc_auth":"<HMAC-SHA256(token, nonce hex)>"}`; the server replies `{"upn_ipc_ok":true}` or `false` and closes. The client verifies `ok` before it sends any request, so a process that squats on the port cannot collect the token. Lines are bounded (4096 bytes) and the handshake has a 5 s timeout. The port file is removed on `Close` only if it still holds the daemon's own port.

The local HTTP proxy (`127.0.0.1`, ephemeral port) is loopback-only and unauthenticated; it accepts plain `http://` absolute-form requests only, strips hop-by-hop headers, serves one request per connection with `Connection: close`, and bounds header parsing (16 KiB request line, 64 KiB header block).

## Installer and release integrity

The release publishes `checksums.txt` for every artifact. When `UPN_RELEASE_GPG_PRIVATE_KEY` is configured in the release workflow, `checksums.txt.sig` (armored detached signature) is published as well, and `install.sh` verifies it when `UPN_RELEASE_GPG_KEY` is set to the URL or path of the armored public key (a missing signature or a failed verification aborts the install). The installer fails closed if it cannot download `checksums.txt`; it never falls back to building a branch. A source build requires `UPN_ALLOW_SOURCE_BUILD=1` and a pinned `UPN_SOURCE_REF` (a release tag such as `v1.0` or a full 40-hex commit; branch names are refused); the commit is fetched by ref, checked out detached, logged with its resolved SHA, and the installed Go toolchain must satisfy the `go` directive in `go.mod`. The Windows installer starts `upnd` elevated; when `upnd` is started unelevated it relaunches itself through UAC and passes the invoking user's IPC socket, token and loopback port-file paths to the elevated child.

## Operational requirements

- Restrict access to `/etc/upn/certs`, client records, and profile exports.
- Keep the persistent server identity and DTLS key backed up securely if continuity across server replacement is required.
- Do not restore an old identity or certificate without distributing new profiles that pin it.
- Keep the server, clients, and Go/Rust/WebRTC dependencies updated; pinning does not patch endpoint vulnerabilities.
- Old `upn://v1/...` profiles are rejected and must be reissued as `upn://v2/...` using `upn server add-client` or the server wizard.
