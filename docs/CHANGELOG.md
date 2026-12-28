# UPN 1.0.0 — Change summary

This release replaces the earlier plaintext-tunnel behavior with mandatory pin-verified TLS. The server persists its TLS key pair under `/etc/upn/certs`, writes the SPKI SHA-256 pin to `server.pin`, and requires client records with an auth-token hash. Go and Android clients verify the profile pin on each connection and send the token only inside TLS; profiles without a pin must be re-issued.

Transports are now `wss` (WebSocket inside TLS, default) and `tcp` (UPN1/UPN2 inside TLS). Plaintext tunnel traffic is rejected. There is no QUIC/UDP support; `quic_port` is only a legacy TCP listener name.

Linux desktop/CLI now means a local SOCKS5/HTTP proxy on `127.0.0.1`, with `upn connect --proxy-env` for shell proxy exports. Linux has no TUN, system-proxy integration, or GUI release. Windows supports its system proxy. Desktop settings persist, minimize-to-tray and auto-reconnect are supported, and unimplemented desktop toggles/settings were removed. Android protects tunnel sockets, does not exclude the app itself from the VPN, matches split-tunnel packages exactly, applies profile DNS through `VpnService`, and reports whether its post-connect test verified the egress IP or only the handshake.

The server wizard applies firewall rules using ufw, firewalld, or nftables and prints the pin. `upn server uninstall` removes installed service and firewall artifacts; `--purge` also removes `/etc/upn` and the `upn` user. The tunnel networks are `10.88.0.0/24` and `fd88::/64`; `/dev/net/tun` is `0660 root:upn` via tmpfiles.d and the systemd unit is hardened. Server-side client-list caching/reload, per-IP rate limiting, concurrent-handshake caps, `max_peers`, and idle timeouts provide additional operational bounds.

CI runs Go race tests, vet and formatting checks, Rust fmt/clippy/tests, Android unit tests plus a debug build, and shell checks on each push and pull request. Android release APKs use a stable GitHub Actions signing keystore. APKs from earlier random-key releases cannot be upgraded in place: export the profile, uninstall the old app, install the new APK, then import the profile.
