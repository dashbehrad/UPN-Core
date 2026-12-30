package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/webrtc"
)

func writeClients(t *testing.T, recs []clientRecord) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "clients.json")
	raw, err := json.Marshal(recs)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestClientStoreSnapshotAndReload(t *testing.T) {
	keyA := hex.EncodeToString(webrtc.CredentialKey("token-a"))
	path := writeClients(t, []clientRecord{
		{ClientID: "client-a", CredentialKey: keyA},
		{ClientID: "revoked", CredentialKey: keyA, Revoked: true},
		// A record written before M8 has only auth_token_sha256: it carries no
		// credential key and must be skipped by the WebRTC registry sync.
		{ClientID: "old-record"},
	})
	store := newClientStore(path)
	recs := store.snapshot()
	if len(recs) != 3 {
		t.Fatalf("snapshot len = %d, want 3", len(recs))
	}

	// The cached snapshot is returned while the file is unchanged (same slice).
	if got := store.snapshot(); &got[0] != &recs[0] {
		t.Fatal("snapshot was re-read although clients.json did not change")
	}

	// A change to clients.json is picked up without a restart.
	next := []clientRecord{
		{ClientID: "client-a", CredentialKey: keyA},
		{ClientID: "client-b", CredentialKey: hex.EncodeToString(webrtc.CredentialKey("token-b"))},
	}
	raw, err := json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	// Make sure the size changes so the mtime/size cache cannot hide the write.
	raw = append(raw, '\n')
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := store.snapshot(); len(got) != 2 || got[1].ClientID != "client-b" {
		t.Fatalf("reloaded snapshot = %+v", got)
	}
}

func TestClientStoreMissingFileIsEmpty(t *testing.T) {
	store := newClientStore(filepath.Join(t.TempDir(), "missing.json"))
	if got := store.snapshot(); len(got) != 0 {
		t.Fatalf("missing clients.json returned %d records", len(got))
	}
}

func TestWebrtcRegistrySyncUsesCredentialKey(t *testing.T) {
	keyA := webrtc.CredentialKey("token-a")
	keyB := webrtc.CredentialKey("token-b")
	reg := webrtc.NewRegistry()
	sync := &webrtcRegistrySync{}

	active := sync.apply(reg, []clientRecord{
		{ClientID: "a", CredentialKey: hex.EncodeToString(keyA)},
		{ClientID: "b", CredentialKey: hex.EncodeToString(keyB)},
		{ClientID: "no-key"},
		{ClientID: "bad-key", CredentialKey: "zz"},
		{ClientID: "revoked", CredentialKey: hex.EncodeToString(keyB), Revoked: true},
	})
	if active != 2 {
		t.Fatalf("active = %d, want 2", active)
	}
	if _, ok := reg.Key("a"); !ok {
		t.Fatal("client a missing from registry")
	}
	if _, ok := reg.Key("no-key"); ok {
		t.Fatal("record without credential_key must not enter the registry")
	}
	if _, ok := reg.Key("bad-key"); ok {
		t.Fatal("record with malformed credential_key must not enter the registry")
	}
	if !reg.Revoked("revoked") {
		t.Fatal("revoked record must be marked revoked")
	}

	// Revoking a, removing b and dropping the unknown records.
	active = sync.apply(reg, []clientRecord{
		{ClientID: "a", CredentialKey: hex.EncodeToString(keyA), Revoked: true},
	})
	if active != 0 {
		t.Fatalf("active after revoke = %d, want 0", active)
	}
	if !reg.Revoked("a") {
		t.Fatal("a must be revoked")
	}
	if _, ok := reg.Key("b"); ok {
		t.Fatal("removed client b must be dropped from the registry")
	}
	if _, ok := reg.Key("revoked"); ok {
		t.Fatal("removed revoked client must be dropped from the registry")
	}
}

func TestLegacyServerConfigKeysPresent(t *testing.T) {
	legacy := []byte(`{"ws_port":8443,"tcp_tls_port":9443,"tls_cert_path":"/etc/upn/certs/fullchain.pem","webrtc_port":3478}`)
	got := legacyServerConfigKeysPresent(legacy)
	want := []string{"ws_port", "tcp_tls_port", "tls_cert_path"}
	if len(got) != len(want) {
		t.Fatalf("legacy keys = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("legacy keys = %v, want %v", got, want)
		}
	}

	clean := []byte(`{"webrtc_port":3478,"webrtc_alt_ports":[8443,2053],"public_endpoint":"203.0.113.7"}`)
	if got := legacyServerConfigKeysPresent(clean); len(got) != 0 {
		t.Fatalf("clean config reported legacy keys %v", got)
	}
	if got := legacyServerConfigKeysPresent([]byte("not json")); got != nil {
		t.Fatalf("invalid json reported %v", got)
	}
}

func TestIPLimiterBoundsBurstAndRefills(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newIPLimiter(60, 3) // 1 token/s, burst 3
	l.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if !l.allow("1.2.3.4") {
			t.Fatalf("burst token %d refused", i)
		}
	}
	if l.allow("1.2.3.4") {
		t.Fatal("4th immediate attempt must be refused")
	}
	if !l.allow("5.6.7.8") {
		t.Fatal("another IP must have its own bucket")
	}
	now = now.Add(2 * time.Second)
	if !l.allow("1.2.3.4") {
		t.Fatal("refilled bucket must allow again")
	}
}

func TestPublicDNSResolverRejectsUnsafeAddresses(t *testing.T) {
	bad := []string{"", "not-an-ip", "127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.1.1", "0.0.0.0", "224.0.0.1", "::1", "fe80::1"}
	for _, s := range bad {
		if got, ok := publicDNSResolver(s); ok {
			t.Fatalf("publicDNSResolver(%q) = %q, true; want rejected", s, got)
		}
	}
	if got, ok := publicDNSResolver(" 1.1.1.1 "); !ok || got != "1.1.1.1" {
		t.Fatalf("publicDNSResolver(1.1.1.1) = %q, %v", got, ok)
	}
}

func TestUsableDNSResolversForInTunnelProxy(t *testing.T) {
	got := usableDNSResolvers([]string{"9.9.9.9", "10.0.0.53", "9.9.9.9", "bad"})
	want := []string{"9.9.9.9", "1.1.1.1"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("usableDNSResolvers = %v, want %v", got, want)
	}
	if got := serverDNSResolver([]string{"10.0.0.53", "8.8.8.8"}); got != "8.8.8.8" {
		t.Fatalf("serverDNSResolver = %q, want 8.8.8.8", got)
	}
	if got := serverDNSResolver(nil); got != "9.9.9.9" {
		t.Fatalf("serverDNSResolver(nil) = %q, want 9.9.9.9", got)
	}
}

// M5: expires_at in clients.json is applied to the registry: an expired
// client's key and ufrags are refused, and extending it brings it back.
func TestWebrtcRegistrySyncExpiry(t *testing.T) {
	key := webrtc.CredentialKey("token-e")
	reg := webrtc.NewRegistry()
	sync := &webrtcRegistrySync{}
	exp := time.Now().Add(time.Hour).Unix()
	rec := clientRecord{ClientID: "e", CredentialKey: hex.EncodeToString(key), ExpiresAt: exp}
	if n := sync.apply(reg, []clientRecord{rec}); n != 1 {
		t.Fatalf("active = %d, want 1", n)
	}
	if _, ok := reg.Key("e"); !ok {
		t.Fatal("client e missing from registry")
	}
	expired := clientRecord{ClientID: "e", CredentialKey: hex.EncodeToString(key), ExpiresAt: time.Now().Add(-time.Hour).Unix()}
	sync.apply(reg, []clientRecord{expired})
	if _, ok := reg.Key("e"); ok {
		t.Fatal("expired client e still has a key")
	}
	if _, ok := reg.Lookup(webrtc.DeriveCredentials("e", key, webrtc.WindowFor(time.Now())).ServerUfrag); ok {
		t.Fatal("expired client e still resolves")
	}
	extended := clientRecord{ClientID: "e", CredentialKey: hex.EncodeToString(key), ExpiresAt: exp + 3600}
	sync.apply(reg, []clientRecord{extended})
	if _, ok := reg.Key("e"); !ok {
		t.Fatal("extended client e missing from registry")
	}
	if _, ok := reg.Lookup(webrtc.DeriveCredentials("e", key, webrtc.WindowFor(time.Now())).ServerUfrag); !ok {
		t.Fatal("extended client e does not resolve")
	}
}
