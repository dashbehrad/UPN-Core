package webrtc

import (
	"fmt"
	"math/rand/v2"

	"github.com/pion/dtls/v3/pkg/protocol/handshake"
	"github.com/upn-network/upn/core/go/internal/clienthello"
	"github.com/upn-network/upn/core/go/internal/dtlsmimic/fingerprints"
	"github.com/upn-network/upn/core/go/internal/dtlsmimic/mimicry"
)

// MimicryAvailable reports whether this binary carries the DTLS ClientHello
// mimicry code. Since UPN 1.0 the mimicry implementation is vendored into
// internal/dtlsmimic (adapted from Psiphon-Labs/covert-dtls, MIT) and is
// always compiled in; the user setting (ClientHello profile) decides whether
// it is used. Kept as a constant for callers that report it.
const MimicryAvailable = true

// fingerprintPool returns the captured DTLS 1.2 ClientHellos of a profile:
// Chrome, Firefox, or both for auto.
func fingerprintPool(profile string) ([]fingerprints.ClientHelloFingerprint, error) {
	norm, err := clienthello.Normalize(profile)
	if err != nil {
		return nil, err
	}
	switch norm {
	case clienthello.Chrome:
		return fingerprints.ChromeFingerprints(), nil
	case clienthello.Firefox:
		return fingerprints.FirefoxFingerprints(), nil
	case clienthello.Off:
		return nil, fmt.Errorf("webrtc: ClientHello profile is off")
	default:
		return fingerprints.GetClientHelloFingerprints(), nil
	}
}

// newMimicryHook returns a DTLS ClientHello hook that replaces pion's
// ClientHello with one of the captured browser DTLS 1.2 ClientHellos in
// internal/dtlsmimic. profile is "auto" (Chrome or Firefox), "chrome" or
// "firefox"; one fingerprint of that family is picked at random per session,
// so every connection does not carry the same hello.
//
// The rest of the handshake is unchanged pion/dtls: the certificate, the key
// exchange, and the DTLS fingerprint the server checks in AUTH are all pion's.
// Only the layout of the client's first flight changes.
func newMimicryHook(profile string) (func(handshake.MessageClientHello) handshake.Message, error) {
	pool, err := fingerprintPool(profile)
	if err != nil {
		return nil, err
	}
	if len(pool) == 0 {
		return nil, fmt.Errorf("webrtc: no captured ClientHello fingerprints for profile %q", profile)
	}
	m := &mimicry.MimickedClientHello{}
	if err := m.LoadFingerprint(pool[rand.IntN(len(pool))]); err != nil {
		return nil, fmt.Errorf("webrtc: dtlsmimic fingerprint: %w", err)
	}
	return m.Hook, nil
}
