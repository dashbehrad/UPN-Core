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

The client never sends its auth token. Both sides derive the four ICE credentials (server and client ufrag/password) from the token with HMAC-SHA256 over the current 60-second time window; the server accepts the current and previous window (±60 s clock skew, credentials valid at most 120 s). The server's UDP listener resolves the server ufrag from the first STUN binding request's `USERNAME` against the active, non-revoked client records and creates the PeerConnection only for a match; unmatched, revoked or rate-limited packets are dropped silently. The server's answer is never sent as SDP: its STUN response carries `MESSAGE-INTEGRITY` keyed by the derived password.

After DTLS and SCTP are up, the client opens the `ctrl` channel and sends `AUTH` containing `client_id`, `session_id`, the SHA-256 fingerprint of the certificate it presented, the fingerprint it saw from the server, a timestamp and an HMAC over these fields keyed by `K = SHA-256("upn-cred-v2|" || auth_token)`. The server checks that the `client_id` matches the record the ufrag resolved to, the timestamp is within 60 s, the server fingerprint equals its own DTLS certificate's, the client fingerprint equals the certificate actually seen in the DTLS handshake, the MAC is valid, and the record is not revoked. Only then does it create the session and attach the client to the data plane (`AUTH_OK`); **no `tun` packet, `dns` query or `s-N` stream is accepted before `AUTH_OK`**, and an unauthenticated PeerConnection is closed after 10 s.

The `ctrl` AUTH binds the client certificate to the session, which is why the server may skip pion's SDP fingerprint check for the synthetic remote description without weakening the session.

## Revocation and rotation

Revocation is immediate for new sessions: removing a record or setting `"revoked": true` in `clients.json` removes its ufrags from the listener map on the next reload, so new STUN requests are dropped; live sessions of a revoked client are closed by the same reload. A profile past `expires_at` is refused at `AUTH`.

Client credential rotation: enroll a replacement with `add-client`, deliver the new profile securely, confirm it works, then revoke the old client. Server identity rotation changes the Ed25519 key and DTLS certificate and therefore the fingerprint in every profile; existing profiles fail closed after such a change, so create and distribute new profiles before rotating. A profile may carry several endpoints (primary port and alternates) with the same fingerprint.

## What this model does and does not protect

When the profile is trustworthy, the pinned DTLS session protects the client-server connection from passive observation and in-transit modification and detects a substituted server certificate. The token-derived credentials bound replay and let the server refuse sessions for unknown or revoked clients without storing the token in the clear. Forward secrecy comes from DTLS (ECDHE), not from the pin.

The model does not hide traffic from either endpoint, does not secure a compromised endpoint, does not hide traffic shape or sizes (no padding), and does not prevent an authorized client from using the service within server policy. DTLS ClientHello mimicry is an optional build (`-tags covertdtls -modfile=go.covert.mod`, `UPN_WEBRTC_DTLS_MIMICRY=1`); it changes only the client's ClientHello and does not mimic the server's flight or hide STUN. There is no TCP fallback: if UDP is blocked, the tunnel does not connect.

Client identity is a bearer token inside the DTLS session; mutual client public-key authentication is not implemented.

## Android profile storage

Android verifies the profile signature and pinned fingerprint on import through the gomobile-bound Go core and fails closed otherwise. The profile is held as app configuration; this is not a hardware-backed trust store or a remote update channel. Protect device access and profile exports accordingly, and re-import a profile issued by the server when the server identity changes.

## Server service account and file ownership

`upn-server` runs as `User=upn Group=upn` under `DevicePolicy=closed`. The installer and the setup wizard give `/etc/upn` and everything in it to `root:upn`: directories are `0750`, files `0640`, and `/etc/upn/certs` is `0770` because `upnd` generates its WebRTC identity, DTLS key/certificate and pin there as the `upn` user. Files left as `root:root` cannot be read by the service account, which leaves the tunnel listener down.

The unit allows the TUN device by path and major:minor (`DeviceAllow=/dev/net/tun rw` and `DeviceAllow=/dev/char/10:200 rw`) and loads the `tun` module through `modprobe@tun.service`. Device group names (`DeviceAllow=char-...`) are resolved against `/proc/devices`, which does not list misc devices such as tun, so such an entry is dropped and the open fails with EPERM.

## In-tunnel DNS

`upnd` answers DNS inside the tunnel itself. The handshake reply advertises the tunnel gateway address (`10.88.0.1`, the first address of the tunnel subnet) as the DNS server instead of an external resolver, so the client sends its queries through the encrypted tunnel rather than relying on carrier or local DNS, which can be filtered or hijacked. The daemon validates that each packet is a DNS query to the gateway from the client's assigned address, answers IPv6 (`AAAA`) queries with an empty `NOERROR` response because the tunnel is IPv4-only, and forwards the rest to the public upstream resolvers configured on the server (`dns_resolvers` in `/etc/upn/server.json`; `1.1.1.1` and `9.9.9.9` are appended when fewer than two usable resolvers are configured). Each upstream is tried over UDP, then TCP if the answer is truncated or UDP fails, and finally over DNS-over-HTTPS (Cloudflare and Google) when the server's own resolver is unreachable. Replies are capped at the client's EDNS buffer size (at most 1232 bytes) and truncated answers are returned with the TC bit set. DNS interception applies only to UDP port 53 addressed to the gateway address; TCP port 53 to the gateway is dropped so it cannot leak to the host. Every other packet, including traffic to private, loopback or link-local destinations, is still subject to the egress policy and is dropped. On the tunnel interface the server installs an IPv6 guard (drops IPv6 tunnel traffic) and clamps TCP MSS to the tunnel MTU.

## Operational requirements

- Restrict access to `/etc/upn/certs`, client records, and profile exports.
- Keep the persistent server identity and DTLS key backed up securely if continuity across server replacement is required.
- Do not restore an old identity or certificate without distributing new profiles that pin it.
- Keep the server, clients, and Go/Rust/WebRTC dependencies updated; pinning does not patch endpoint vulnerabilities.
- Old `upn://v1/...` profiles are rejected and must be reissued as `upn://v2/...` using `upn server add-client` or the server wizard.
