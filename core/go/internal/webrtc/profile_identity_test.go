package webrtc

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadOrCreateProfileIdentityPersists(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "certs", "identity_ed25519.key")
	pubPath := filepath.Join(dir, "certs", "identity_ed25519.pub")

	first, err := LoadOrCreateProfileIdentity(keyPath, pubPath)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if len(first.Private) != ed25519.PrivateKeySize || len(first.Public) != ed25519.PublicKeySize {
		t.Fatalf("bad key sizes %d/%d", len(first.Private), len(first.Public))
	}
	if first.PublicHex != hex.EncodeToString(first.Public) || len(first.PublicHex) != 64 {
		t.Fatalf("public hex %q", first.PublicHex)
	}
	if info, err := os.Stat(keyPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode: %v %v", info, err)
	}
	pubPEM, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pubPEM), "BEGIN PUBLIC KEY") {
		t.Fatalf("pub file is not a PEM public key")
	}

	second, err := LoadOrCreateProfileIdentity(keyPath, pubPath)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if second.PublicHex != first.PublicHex || !second.Private.Equal(first.Private) {
		t.Fatalf("identity changed across reload")
	}

	// A signature made with the reloaded key verifies with the public hex.
	msg := []byte("upn-v2-test")
	sig := ed25519.Sign(second.Private, msg)
	if !ed25519.Verify(first.Public, msg, sig) {
		t.Fatalf("signature does not verify")
	}

	// A deleted .pub is regenerated from the private key.
	_ = os.Remove(pubPath)
	third, err := LoadOrCreateProfileIdentity(keyPath, pubPath)
	if err != nil || third.PublicHex != first.PublicHex {
		t.Fatalf("regenerate pub: %v", err)
	}
	if _, err := os.Stat(pubPath); err != nil {
		t.Fatalf("pub not rewritten: %v", err)
	}

	// Default pub path sits next to the key.
	def, err := LoadOrCreateProfileIdentity(filepath.Join(dir, "other.key"), "")
	if err != nil {
		t.Fatal(err)
	}
	if def.PublicHex == first.PublicHex {
		t.Fatalf("separate key path reused the identity")
	}
	if _, err := os.Stat(filepath.Join(dir, "other.pub")); err != nil {
		t.Fatalf("default pub path: %v", err)
	}
}

func TestLoadOrCreateProfileIdentityRejectsGarbage(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "identity_ed25519.key")
	if err := os.WriteFile(keyPath, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateProfileIdentity(keyPath, ""); err == nil {
		t.Fatalf("want error for non-PEM key file")
	}
	if _, err := LoadOrCreateProfileIdentity("", ""); err == nil {
		t.Fatalf("want error for empty key path")
	}
}

func TestFingerprintV2AndMTUClamp(t *testing.T) {
	if got := FingerprintV2("sha-256 29:7c:66:84:ac:b0:69:a3:b6:2c:d8:3a:fe:47:7e:30:1f:66:b2:6c:0b:ad:69:e2:b1:f9:d3:09:c8:e7:2d:21"); got != "sha-256:29:7C:66:84:AC:B0:69:A3:B6:2C:D8:3A:FE:47:7E:30:1F:66:B2:6C:0B:AD:69:E2:B1:F9:D3:09:C8:E7:2D:21" {
		t.Fatalf("FingerprintV2 = %q", got)
	}
	if got := FingerprintV2("sha-256:AA:BB"); got != "sha-256:AA:BB" {
		t.Fatalf("FingerprintV2 short = %q", got)
	}
	if MinProfileMTU != 1100 || MaxProfileMTU != 1500 || DefaultProfileMTU != 1280 {
		t.Fatalf("MTU bounds = %d..%d (default %d), want 1100..1500 (default 1280)", MinProfileMTU, MaxProfileMTU, DefaultProfileMTU)
	}
	// 1280 is the default for zero/unset; the 1100 floor stays for explicit
	// small values, values up to 1500 are kept, and anything above 1500 is
	// clamped down.
	for in, want := range map[int]int{
		0: 1280, -1: 1280, 1: 1100, 500: 1100, 1099: 1100,
		1100: 1100, 1125: 1125, 1150: 1150, 1279: 1279,
		1280: 1280, 1281: 1281, 1380: 1380, 1500: 1500, 1501: 1500, 9000: 1500,
	} {
		if got := ClampProfileMTU(in); got != want {
			t.Fatalf("ClampProfileMTU(%d) = %d, want %d", in, got, want)
		}
	}
}
