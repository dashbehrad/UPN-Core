package profile

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/config"
)

const storeTestFP = "sha-256:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"

func storeV2Profile(t *testing.T, id string) (config.CanonicalProfile, ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	payload := config.V2ProfilePayload{
		ProtocolVersion:   config.ProtocolVersionV2,
		ProfileID:         id,
		ProfileName:       "Store " + id,
		IssuedAt:          now.Add(-time.Hour).Unix(),
		ExpiresAt:         now.Add(24 * time.Hour).Unix(),
		ServerEndpoints:   []config.WebRTCEndpoint{{Transport: config.V2TransportDirect, Address: "203.0.113.9", Port: 3478, DTLSFingerprint: storeTestFP}},
		ClientCredentials: config.V2ClientCredentials{ClientID: "alice", AuthToken: strings.Repeat("ab", 24)},
		MTU:               1100,
		RoutingPolicy:     config.RoutingPolicy{FullTunnel: true},
		DNSDefaults:       config.DNSDefaults{Mode: "auto"},
		VPNAddresses:      config.VPNAddresses{IPv4CIDR: "10.88.0.0/24"},
	}
	if err := config.SignV2Profile(&payload, priv); err != nil {
		t.Fatalf("sign: %v", err)
	}
	p, err := config.ProfileFromV2(payload)
	if err != nil {
		t.Fatalf("ProfileFromV2: %v", err)
	}
	return *p, priv
}

func TestStoreImportsV2ProfileAndPinsServerIdentity(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	s := NewStore()

	p, _ := storeV2Profile(t, "v2-1")
	sum, err := s.Import(p)
	if err != nil {
		t.Fatalf("Import v2: %v", err)
	}
	if sum.ProfileFormat != config.FormatVersionV2 {
		t.Fatalf("summary profile_format = %d", sum.ProfileFormat)
	}
	if len(sum.AllowedTransports) != 1 || sum.AllowedTransports[0] != "webrtc" {
		t.Fatalf("allowed transports = %v", sum.AllowedTransports)
	}
	if len(sum.ServerEndpoints) != 1 || sum.ServerEndpoints[0] != "203.0.113.9:3478" {
		t.Fatalf("server endpoints = %v", sum.ServerEndpoints)
	}
	if len(sum.FingerprintSHA256) != 64 {
		t.Fatalf("fingerprint = %q", sum.FingerprintSHA256)
	}
	got, ok := s.GetActive()
	if !ok || !got.IsV2() || got.WebRTC == nil || len(got.WebRTC.Endpoints) != 1 {
		t.Fatalf("active profile lost v2 data: %+v", got)
	}

	// Re-importing the same profile id with the same identity is fine (refresh).
	if _, err := s.Import(p); err != nil {
		t.Fatalf("re-import same identity: %v", err)
	}

	// The same profile id with a different server Ed25519 key is rejected: the
	// identity is pinned until the profile is removed.
	other, _ := storeV2Profile(t, "v2-1")
	if other.WebRTC.ServerIdentityEd25519 == p.WebRTC.ServerIdentityEd25519 {
		t.Fatal("test keys are identical")
	}
	if _, err := s.Import(other); !errors.Is(err, ErrIdentityChanged) {
		t.Fatalf("import changed identity: err = %v, want ErrIdentityChanged", err)
	}
	if err := s.Remove("v2-1"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, err := s.Import(other); err != nil {
		t.Fatalf("import after remove: %v", err)
	}
}

// TestStoreRejectsV1Profiles: the v1 profile path was removed in M8. Import
// refuses a v1 profile with ErrLegacyProfile (the "reissue from the server"
// message) and stores nothing.
func TestStoreRejectsV1Profiles(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	s := NewStore()
	v1 := config.CanonicalProfile{
		AllowedTransports: []string{"tcp", "wss"},
		ClientCredentials: config.ClientCredentials{ClientID: "client-1", PublicKey: "pk", AuthToken: strings.Repeat("cd", 24)},
		DNSDefaults:       config.DNSDefaults{Mode: "auto"},
		MTU:               1380,
		PeerIdentity:      "peer-1",
		ProfileID:         "v1-1",
		ProfileName:       "Legacy",
		ProtocolVersion:   1,
		RoutingPolicy:     config.RoutingPolicy{FullTunnel: true},
		ServerEndpoints:   []string{"203.0.113.7:443"},
		VPNAddresses:      config.VPNAddresses{IPv4CIDR: "10.88.0.0/24"},
	}
	if _, err := s.Import(v1); !errors.Is(err, config.ErrLegacyProfile) {
		t.Fatalf("Import v1: err = %v, want ErrLegacyProfile", err)
	}
	if got := s.List(); len(got) != 0 {
		t.Fatalf("store not empty after v1 rejection: %+v", got)
	}
	if _, ok := s.GetActive(); ok {
		t.Fatal("GetActive returned a profile after v1 rejection")
	}
}
