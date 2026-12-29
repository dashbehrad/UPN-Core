//go:build !covertdtls

package webrtc

import (
	"errors"

	"github.com/pion/dtls/v3/pkg/protocol/handshake"
)

// MimicryAvailable reports whether this binary was built with the covert-dtls
// DTLS ClientHello mimicry option: `-tags covertdtls -modfile=go.covert.mod`
// (see docs/WEBRTC_IMPLEMENTATION_PLAN.md §21). Default builds are plain
// pion/dtls and report false.
const MimicryAvailable = false

// errMimicryNotBuilt is returned when a DialConfig asks for DTLSMimicry in a
// binary that does not carry the covert-dtls code.
var errMimicryNotBuilt = errors.New("webrtc: DTLS ClientHello mimicry is not in this build (build with -tags covertdtls -modfile=go.covert.mod)")

func newMimicryHook() (func(handshake.MessageClientHello) handshake.Message, error) {
	return nil, errMimicryNotBuilt
}
