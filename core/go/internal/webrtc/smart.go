package webrtc

import (
	"math/rand/v2"

	"github.com/upn-network/upn/core/go/internal/clienthello"
	"github.com/upn-network/upn/core/go/internal/dtlsmimic/fingerprints"
	"github.com/upn-network/upn/core/go/internal/dtlsmimic/mimicry"
	"github.com/upn-network/upn/core/go/internal/smarttun"
)

// smartFakeProvider returns a smarttun.FakeProvider that builds the fake
// ClientHello record from the captured browser ClientHello fingerprints of
// the given profile ("auto", "chrome", "firefox"). The record is a valid
// DTLS 1.2 ClientHello record of the same family the real handshake uses, so
// the in-path DPI cannot tell the fake from a real first flight. An unknown
// or "off" profile uses all captured fingerprints.
func smartFakeProvider(profile string) smarttun.FakeProvider {
	family := clienthello.Auto
	if norm, err := clienthello.Normalize(profile); err == nil {
		family = norm
	}
	return func() []byte {
		var pool []fingerprints.ClientHelloFingerprint
		switch family {
		case clienthello.Chrome:
			pool = fingerprints.ChromeFingerprints()
		case clienthello.Firefox:
			pool = fingerprints.FirefoxFingerprints()
		default:
			pool = fingerprints.GetClientHelloFingerprints()
		}
		if len(pool) == 0 {
			return nil
		}
		m := &mimicry.MimickedClientHello{}
		if err := m.LoadFingerprint(pool[rand.IntN(len(pool))]); err != nil {
			return nil
		}
		body, err := m.Marshal()
		if err != nil {
			return nil
		}
		return smarttun.FakeFromClientHello(body)
	}
}
