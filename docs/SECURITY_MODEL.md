# UPN Security Model

This document describes the 1.0.0 pinned-TLS behavior. It supersedes earlier audit-era transport descriptions in this repository.

## Trust anchors and server identity

At first server start, UPN generates a TLS certificate/key pair under `/etc/upn/certs` if no pair exists. It persists and reuses that pair; normal restarts do not generate a replacement. The corresponding pin is written to `/etc/upn/certs/server.pin` as base64-encoded SHA-256 of the certificate's DER SubjectPublicKeyInfo (SPKI).

An issued profile can carry the `server_pin` field. Current Go and Android clients require a pin to be present and verify it on every connection. A missing or mismatched pin fails closed. This prevents a network attacker from substituting a different server certificate/key without also replacing the trusted pin in the profile or client storage.

Profiles and pins must be delivered to clients through a trusted channel. Pinning cannot compensate for a profile obtained from an attacker who can replace both the profile and its pin.

## TLS-only listeners and client token

Both supported transports use TLS:

- `wss` is WebSocket inside TLS (the default, normally exposed on port 443).
- `tcp` is the UPN1/UPN2 protocol directly inside TLS on the configured TCP TLS listener.

The server rejects plaintext tunnel connections. There is no unauthenticated TLS mode, and client records without `auth_token_sha256` are not accepted. After validating the pinned TLS server identity, clients send their bearer authentication token only within that TLS channel. The server stores/checks the token hash as part of client authorization.

The pin authenticates the server key to the client; the token authenticates the client to the server. These are distinct roles. UPN does not currently implement mutual client public-key authentication.

## What this model does and does not protect

When the profile pin is trustworthy, pin-verified TLS protects the client-server connection from passive network observation and in-transit modification and detects a substituted server key. It does not hide traffic from either endpoint, secure a compromised endpoint, or prevent an authorized client from using the service in ways allowed by server policy.

UPN does not add a separate forward-secrecy property beyond the TLS implementation, key exchange, and configuration in use. The pin is an identity check, not an encryption algorithm or a forward-secrecy guarantee. Review the TLS stack/configuration and its supported protocol versions independently.

## Pin distribution and rotation

Treat `/etc/upn/certs/server.pin` and issued profiles as security-sensitive. Distribute the pin/profile through an authenticated, trusted channel. Do not assume that obtaining a profile from an untrusted source is safe merely because it contains a pin.

Server key rotation changes the SPKI and therefore the pin. Existing profiles will fail closed after such a change; create and securely distribute profiles containing the new pin before clients reconnect. Client credential rotation is separate: issue a fresh client profile, validate it, and revoke the old client record.

## Android pin storage

Android verifies the pin from the imported profile on every connection and fails closed on missing or mismatched pins. The profile and its pin are held as app configuration; this mechanism is not a hardware-backed trust store or a remote pin-update channel. Protect device access and profile exports accordingly. Re-import a profile issued by the server when the pin changes.

## Server service account and file ownership

`upn-server` runs as `User=upn Group=upn` under `DevicePolicy=closed`. The installer and the setup wizard give `/etc/upn` and everything in it to `root:upn`: directories are `0750`, files `0640`, and `/etc/upn/certs` is `0770` because upnd generates its TLS key, certificate and pin there as the `upn` user. Files left as `root:root` cannot be read by the service account, which leaves the tunnel listeners down.

The unit allows the TUN device by path and major:minor (`DeviceAllow=/dev/net/tun rw` and `DeviceAllow=/dev/char/10:200 rw`) and loads the `tun` module through `modprobe@tun.service`. Device group names (`DeviceAllow=char-...`) are resolved against `/proc/devices`, which does not list misc devices such as tun, so such an entry is dropped and the open fails with EPERM.

## In-tunnel DNS

`upnd` answers DNS inside the tunnel itself. The handshake reply advertises the tunnel gateway address (`10.88.0.1`, the first address of the tunnel subnet) as the DNS server instead of an external resolver, so the client sends its queries through the encrypted tunnel rather than relying on carrier or local DNS, which can be filtered or hijacked. The daemon validates that each packet is a DNS query to the gateway from the client's assigned address, answers IPv6 (`AAAA`) queries with an empty `NOERROR` response because the tunnel is IPv4-only, and forwards the rest to the public upstream resolvers configured on the server (`dns_resolvers` in `/etc/upn/server.json`; `1.1.1.1` and `9.9.9.9` are appended when fewer than two usable resolvers are configured). Each upstream is tried over UDP, then TCP if the answer is truncated or UDP fails, and finally over DNS-over-HTTPS (Cloudflare and Google) when the server's own resolver is unreachable. Replies are capped at the client's EDNS buffer size (at most 1232 bytes) and truncated answers are returned with the TC bit set. DNS interception applies only to UDP port 53 addressed to the gateway address; TCP port 53 to the gateway is dropped so it cannot leak to the host. Every other packet, including traffic to private, loopback or link-local destinations, is still subject to the egress policy and is dropped.

## Operational requirements

- Restrict access to `/etc/upn/certs`, client records, and profile exports.
- Keep the persistent server key and pin backed up securely if continuity across server replacement is required.
- Do not restore an old key without also ensuring clients trust its corresponding pin.
- Keep the server, clients, and TLS dependencies updated; pinning does not patch endpoint vulnerabilities.
- A profile without `server_pin` is obsolete for current clients and must be re-issued using `upn server add-client` or the server wizard.
