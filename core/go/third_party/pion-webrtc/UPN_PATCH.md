# Local pion/webrtc fork (UPN Smart TUN)

This directory is `github.com/pion/webrtc/v4` v4.2.32 (MIT, see `LICENSE`),
vendored so UPN can carry one small patch for Smart TUN. The main module
replaces the upstream module with this copy:

    replace github.com/pion/webrtc/v4 => ./third_party/pion-webrtc

Only non-test sources are kept, plus `LICENSE`, `LICENSES/`, `go.mod` and
`go.sum`. Everything is unchanged from upstream v4.2.32 except:

- `settingengine.go`: new `SettingEngine.SetDTLSHandshakeMTU(mtu int)` and
  the `dtls.handshakeMTU` field. It is UPN's own addition.
- `dtlstransport.go`: `dtlsSharedOptions` appends `dtls.WithMTU(handshakeMTU)`
  when the value is > 0, for both the DTLS client and the DTLS server role.

What it does: pion/dtls fragments handshake messages into records of at most
`WithMTU` bytes (default 1200) and sends each fragment as its own datagram.
With the patch the UPN client (Smart TUN) and the UPN server can both lower
that handshake MTU (default Smart TUN value: 64), so the DTLS handshake
leaves as several small datagrams instead of a few large ones. The tunnel
MTU, STUN and application data are not affected.

The upstream license (MIT) applies to this directory; the patch is released
under the same license as the rest of UPN (see the repository `LICENSE` and
`NOTICE`).
