package main

import (
	"fmt"

	"github.com/upn-network/upn/core/go/internal/smarttun"
)

// defaultHandshakeMTU is the DTLS handshake MTU used when server.json has no
// handshake_mtu key: pion/dtls's own default. Existing clients handle it
// unchanged; only a configured value (64, the Smart TUN default) fragments
// the server's handshake flight further.
const defaultHandshakeMTU = 1200

// resolveHandshakeMTU returns the DTLS handshake MTU of the WebRTC listeners
// from server.json's optional handshake_mtu and, when the configured value is
// unusable, a warning to log. An unset key is the default (1200) silently; a
// value outside smarttun.MinHandshakeMTU..MaxHandshakeMTU falls back to the
// default with a warning, so a typo never stops the server from starting.
func resolveHandshakeMTU(cfg serverFileConfig) (int, string) {
	if cfg.HandshakeMTU == nil {
		return defaultHandshakeMTU, ""
	}
	v := *cfg.HandshakeMTU
	if v < smarttun.MinHandshakeMTU || v > smarttun.MaxHandshakeMTU {
		return defaultHandshakeMTU, fmt.Sprintf("warning: server.json handshake_mtu %d is out of range %d..%d; using %d",
			v, smarttun.MinHandshakeMTU, smarttun.MaxHandshakeMTU, defaultHandshakeMTU)
	}
	return v, ""
}
