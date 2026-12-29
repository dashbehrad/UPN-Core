package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/profile"
)

func testV2URI(t *testing.T, password string) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	payload := config.V2ProfilePayload{
		ProtocolVersion:   config.ProtocolVersionV2,
		ProfileID:         "cli-v2",
		ProfileName:       "CLI v2",
		IssuedAt:          now.Add(-time.Hour).Unix(),
		ExpiresAt:         now.Add(24 * time.Hour).Unix(),
		ServerEndpoints:   []config.WebRTCEndpoint{{Transport: config.V2TransportDirect, Address: "203.0.113.5", Port: 3478, DTLSFingerprint: "sha-256:" + strings.Repeat("ab:", 31) + "ab"}},
		ClientCredentials: config.V2ClientCredentials{ClientID: "alice", AuthToken: strings.Repeat("cd", 24)},
		MTU:               1100,
		RoutingPolicy:     config.RoutingPolicy{FullTunnel: true},
		DNSDefaults:       config.DNSDefaults{Mode: "auto"},
		VPNAddresses:      config.VPNAddresses{IPv4CIDR: "10.88.0.0/24"},
	}
	if err := config.SignV2Profile(&payload, priv); err != nil {
		t.Fatal(err)
	}
	uri, err := config.EncryptProfileV2WithParams(payload, password, 16384, 1, 1, make([]byte, 16), make([]byte, 24))
	if err != nil {
		t.Fatal(err)
	}
	return uri
}

// TestImportProfileURIV2 is the CLI wiring test for -import-profile: a
// upn://v2 URI is decrypted and stored in the profile store with its WebRTC
// endpoints, and a wrong password stores nothing.
func TestImportProfileURIV2(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	store := profile.NewStore()
	uri := testV2URI(t, "cli-pass")

	if _, err := importProfileURI(store, uri, "wrong"); err == nil {
		t.Fatal("wrong password accepted")
	}
	if len(store.List()) != 0 {
		t.Fatalf("store not empty after failed import: %+v", store.List())
	}
	sum, err := importProfileURI(store, "  "+uri+"\n", "cli-pass")
	if err != nil {
		t.Fatalf("importProfileURI: %v", err)
	}
	if sum.ProfileID != "cli-v2" || sum.ProfileFormat != 2 {
		t.Fatalf("summary: %+v", sum)
	}
	if len(sum.ServerEndpoints) != 1 || sum.ServerEndpoints[0] != "203.0.113.5:3478" {
		t.Fatalf("endpoints: %v", sum.ServerEndpoints)
	}
	p, ok := store.GetActive()
	if !ok || !p.IsV2() || p.WebRTC == nil {
		t.Fatalf("stored profile lost v2 data: %+v", p)
	}
	if p.MTU != 1100 || len(p.WebRTC.Endpoints) != 1 || p.WebRTC.Endpoints[0].Port != 3478 {
		t.Fatalf("stored v2 profile: %+v", p.WebRTC)
	}
	if _, err := importProfileURI(store, "   ", "x"); err == nil {
		t.Fatal("empty URI accepted")
	}
}

// A upn://v1 URI gets the migration message and stores nothing.
func TestImportProfileURIV1GetsReissueMessage(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	store := profile.NewStore()
	_, err := importProfileURI(store, "upn://v1/eyJ2ZXJzaW9uIjoxfQ", "cli-pass")
	if err == nil {
		t.Fatal("v1 URI accepted")
	}
	for _, want := range []string{"upn://v1", "no longer supported", "reissue", "upn://v2", "server"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("v1 import error %q missing %q", err, want)
		}
	}
	if len(store.List()) != 0 {
		t.Fatalf("store not empty after v1 rejection: %+v", store.List())
	}
}
