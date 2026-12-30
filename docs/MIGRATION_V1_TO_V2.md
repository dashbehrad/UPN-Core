# Migrating from `upn://v1` to `upn://v2` (WebRTC-only 1.0)

UPN 1.0 is WebRTC-only. The old TLS/WebSocket transports and the `upn://v1/...` profile format were removed, so a v1 profile no longer connects. This page is the short version of what to do; the details are in [SECURITY_MODEL.md](SECURITY_MODEL.md) and [the implementation plan](WEBRTC_IMPLEMENTATION_PLAN.md).

## What changed

- The server listens on one UDP port (`webrtc_port`, default `3478`; alternates `8443`, `2053`) and speaks WebRTC (DTLS over UDP) instead of TLS/WebSocket over TCP.
- Profiles are `upn://v2/...`: they carry the server's IPv4 address, UDP port and DTLS certificate fingerprint, the server's Ed25519 identity and a signature. They no longer contain `server_pin`, `allowed_transports`, `relay_endpoints` or a client public key.
- `upnd` no longer creates a legacy TLS certificate or `/etc/upn/certs/server.pin`. It persists its Ed25519 identity, DTLS certificate/key and `/etc/upn/certs/webrtc.pin`.
- `server.json` needs only the WebRTC keys (`webrtc_port`, optional `webrtc_alt_ports`, `public_endpoint`). Legacy keys (`ws_port`, `tcp_tls_port`, `quic_port`, `relay_port`, `tls_cert_path`, `tls_key_path`) are ignored with a startup warning.
- On Windows the desktop client uses TUN mode by default for v2 profiles and falls back to System Proxy automatically if the TUN adapter cannot be activated. System Proxy remains available as the secondary mode.

## What you see with an old profile

Importing or connecting with a `upn://v1/...` profile fails with:

> this profile is an old upn://v1 profile, which is no longer supported; reissue a upn://v2 profile from the server (run `upnd -add-client <name>` on the server) and import it again

Android, the desktop app, the CLI and `upnd -import-profile` all show this message; no traffic is attempted.

## Steps on the server

1. Update the server to this build (`install.sh` from the release, or rebuild). The installer fails closed if it cannot download `checksums.txt`; to verify a signed manifest set `UPN_RELEASE_GPG_KEY` to the URL or path of the release public key. A source build is opt-in and pinned: `sudo UPN_ALLOW_SOURCE_BUILD=1 UPN_SOURCE_REF=v1.0 bash install.sh` (a release tag or a full 40-hex commit; the installer no longer falls back to `main`). On first start `upnd` generates the WebRTC identity and DTLS certificate in `/etc/upn/certs` and writes `webrtc.pin`.
2. Make sure UDP is open for the chosen port(s). The setup wizard (`sudo upn server install`) or `upn server` firewall handling opens `webrtc_port` and `webrtc_alt_ports` (UDP only).
3. Reissue a profile for every client:
   ```bash
   sudo upn server add-client <name>
   ```
   (or `sudo upnd -server-config /etc/upn/server.json -add-client <name> -profile-password '<password>'`). Remove the old client record if you replace it: `sudo upn server revoke-client <client_id>`.
4. Deliver the new `upn://v2/...` profile and its password through a trusted channel. Old `clients.json` records without a WebRTC credential key cannot open a session and should be replaced.

## Steps on the client

1. Update the client (Windows installer, Linux binaries, Android APK).
2. Import the new `upn://v2/...` profile (`upn import <uri-or-file>`, the desktop app, or Android → Configurations). Remove the old v1 profile.
3. Connect. Windows uses TUN mode by default; if the TUN adapter cannot start, the client falls back to System Proxy and shows the reason. `upnd` asks for administrator rights through UAC when it is started unelevated; declining keeps System Proxy mode working. On Android, if the tunnel fails, the app points to Android's "Block connections without VPN" setting (UPN has no built-in kill switch), and a no-traffic stall keeps the VPN interface up instead of dropping it. Linux CLI/core use the same core (TUN mode when the process can create a TUN interface, otherwise the local SOCKS5/HTTP proxy, `upn connect --proxy-env`).

## Rolling back

The previous release binary (the `v1.0` tag before this migration) still accepts v1 profiles and its old TLS certificate/key in `/etc/upn/certs`; the WebRTC build leaves those files untouched if they exist, so a rollback needs only the old binary and the old profiles. Do not run both versions against the same `clients.json` at once: v2 records carry a WebRTC credential key the old server ignores, and v1 records are not usable by the new server.
