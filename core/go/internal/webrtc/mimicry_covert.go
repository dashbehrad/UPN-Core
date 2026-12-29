//go:build covertdtls

package webrtc

import (
	"fmt"

	"github.com/Psiphon-Labs/covert-dtls/pkg/mimicry"
	"github.com/pion/dtls/v3/pkg/protocol/handshake"
)

// MimicryAvailable reports whether this binary was built with the covert-dtls
// DTLS ClientHello mimicry option: `-tags covertdtls -modfile=go.covert.mod`
// (see docs/WEBRTC_IMPLEMENTATION_PLAN.md §21). This file is only compiled
// with that tag; default builds use mimicry_disabled.go and stay on plain
// pion/dtls.
const MimicryAvailable = true

// newMimicryHook returns a DTLS ClientHello hook that replaces pion's
// ClientHello with one of the browser DTLS 1.2 ClientHellos captured by
// covert-dtls (Chrome and Firefox, versions up to Chrome 138 / Firefox 148 at
// the pinned version). The fingerprint is picked at random per session
// (LoadRandomFingerprint), so every connection does not carry the same hello.
//
// The rest of the handshake is unchanged pion/dtls: the certificate, the key
// exchange, and the DTLS fingerprint the server checks in AUTH are all pion's.
// Only the layout of the client's first flight changes.
func newMimicryHook() (func(handshake.MessageClientHello) handshake.Message, error) {
	m := &mimicry.MimickedClientHello{}
	if err := m.LoadRandomFingerprint(); err != nil {
		return nil, fmt.Errorf("webrtc: covert-dtls fingerprint: %w", err)
	}
	return m.Hook, nil
}
