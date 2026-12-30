package webrtc

import (
	"encoding/hex"
	"net"
	"testing"

	"github.com/upn-network/upn/core/go/internal/clienthello"
	"github.com/upn-network/upn/core/go/internal/dtlsmimic/fingerprints"
)

// The ClientHello profile decides which browser family the captured hello
// comes from: "chrome" only Chrome, "firefox" only Firefox, "auto" both, and
// "off" is not a mimicry profile at all.
func TestFingerprintPoolFamilies(t *testing.T) {
	chrome, err := fingerprintPool(clienthello.Chrome)
	if err != nil {
		t.Fatalf("fingerprintPool(chrome): %v", err)
	}
	firefox, err := fingerprintPool(clienthello.Firefox)
	if err != nil {
		t.Fatalf("fingerprintPool(firefox): %v", err)
	}
	auto, err := fingerprintPool(clienthello.Auto)
	if err != nil {
		t.Fatalf("fingerprintPool(auto): %v", err)
	}
	if len(chrome) == 0 || len(firefox) == 0 {
		t.Fatalf("empty pool: chrome=%d firefox=%d", len(chrome), len(firefox))
	}
	// Chrome and Firefox pools are disjoint, and together they are the whole
	// capture set (GetClientHelloFingerprints may repeat one constant, so
	// compare sets). Values are raw ClientHello hex, so compare them directly.
	autoSet := map[fingerprints.ClientHelloFingerprint]bool{}
	for _, fp := range auto {
		autoSet[fp] = true
	}
	chromeSet := map[fingerprints.ClientHelloFingerprint]bool{}
	for _, fp := range chrome {
		if chromeSet[fp] {
			t.Errorf("duplicate fingerprint in the chrome pool: %.40s", fp)
		}
		chromeSet[fp] = true
		if !autoSet[fp] {
			t.Errorf("chrome fingerprint missing from the auto pool: %.40s", fp)
		}
	}
	firefoxSet := map[fingerprints.ClientHelloFingerprint]bool{}
	for _, fp := range firefox {
		if firefoxSet[fp] {
			t.Errorf("duplicate fingerprint in the firefox pool: %.40s", fp)
		}
		firefoxSet[fp] = true
		if !autoSet[fp] {
			t.Errorf("firefox fingerprint missing from the auto pool: %.40s", fp)
		}
		if chromeSet[fp] {
			t.Errorf("fingerprint is in both the chrome and firefox pools: %.40s", fp)
		}
	}
	if len(chromeSet)+len(firefoxSet) != len(autoSet) {
		t.Fatalf("auto pool has %d distinct fingerprints, want chrome(%d)+firefox(%d)", len(autoSet), len(chromeSet), len(firefoxSet))
	}
	if _, err := fingerprintPool(clienthello.Off); err == nil {
		t.Fatal("fingerprintPool(off) succeeded, want an error")
	}
	if _, err := fingerprintPool("safari"); err == nil {
		t.Fatal("fingerprintPool(safari) succeeded, want an error")
	}
	for _, profile := range []string{clienthello.Auto, clienthello.Chrome, clienthello.Firefox, " chromium "} {
		hook, err := newMimicryHook(profile)
		if err != nil || hook == nil {
			t.Errorf("newMimicryHook(%q): hook nil = %v, err = %v; want a hook", profile, hook == nil, err)
		}
	}
	if hook, err := newMimicryHook(clienthello.Off); err == nil || hook != nil {
		t.Errorf("newMimicryHook(off): hook nil = %v, err = %v; want an error", hook == nil, err)
	}
}

// On the wire: a "chrome" or "firefox" profile sends only a hello from that
// family, and "off" sends the plain pion hello that matches no capture.
func TestMimicryProfileOnWire(t *testing.T) {
	l, _ := testListenerWithDataPlane(t, nil)
	target := &net.UDPAddr{IP: net.ParseIP(l.Endpoint().Addr), Port: l.Endpoint().Port}
	stableOf := func(fp fingerprints.ClientHelloFingerprint) string {
		raw, err := hex.DecodeString(string(fp))
		if err != nil {
			t.Fatalf("fingerprint: %v", err)
		}
		return string(stableClientHello(t, raw))
	}
	chrome, _ := fingerprintPool(clienthello.Chrome)
	firefox, _ := fingerprintPool(clienthello.Firefox)
	chromeStable := map[string]bool{}
	for _, fp := range chrome {
		chromeStable[stableOf(fp)] = true
	}
	firefoxStable := map[string]bool{}
	for _, fp := range firefox {
		firefoxStable[stableOf(fp)] = true
	}
	// The two families are distinct on the wire.
	for st := range chromeStable {
		if firefoxStable[st] {
			t.Fatalf("a Chrome and a Firefox fingerprint share the same stable hello")
		}
	}

	dial := func(profile string) []byte {
		t.Helper()
		proxy, port := startMimicProxy(t, target)
		sess, err := dialViaMimicProxy(t, l, port, func(c *DialConfig) {
			c.DTLSMimicry = true
			c.ClientHelloProfile = profile
		})
		if err != nil {
			t.Fatalf("dial with profile %q: %v", profile, err)
		}
		sess.Close()
		body, err := proxy.dtlsClientHelloBody()
		if err != nil {
			t.Fatalf("profile %q capture: %v", profile, err)
		}
		return body
	}

	body := dial(clienthello.Chrome)
	st := string(stableClientHello(t, body))
	if !chromeStable[st] || firefoxStable[st] {
		t.Fatalf("profile chrome: hello is not a Chrome capture (chrome=%v firefox=%v)", chromeStable[st], firefoxStable[st])
	}
	body = dial(clienthello.Firefox)
	st = string(stableClientHello(t, body))
	if !firefoxStable[st] || chromeStable[st] {
		t.Fatalf("profile firefox: hello is not a Firefox capture (firefox=%v chrome=%v)", firefoxStable[st], chromeStable[st])
	}
	body = dial(clienthello.Auto)
	st = string(stableClientHello(t, body))
	if !chromeStable[st] && !firefoxStable[st] {
		t.Fatal("profile auto: hello matches neither Chrome nor Firefox capture")
	}
	// "off": DTLSMimicry is still true, but the profile turns the hook off,
	// so the plain pion hello leaves the socket.
	body = dial(clienthello.Off)
	st = string(stableClientHello(t, body))
	if chromeStable[st] || firefoxStable[st] {
		t.Fatal("profile off: hello matches a captured fingerprint, want the plain pion hello")
	}
}
