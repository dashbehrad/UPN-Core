package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/webrtc"
)

func writeEnrollFixture(t *testing.T, cfg map[string]any, clients string) string {
	t.Helper()
	dir := t.TempDir()
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "server.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if clients != "" {
		if err := os.WriteFile(filepath.Join(dir, "clients.json"), []byte(clients), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return cfgPath
}

func enrollTestConfig() map[string]any {
	return map[string]any{
		"display_name":          "Lab Server",
		"public_endpoint":       "127.0.0.1",
		"ipv4_subnet":           "10.88.0.0/24",
		"ipv6_subnet":           "fd88::/64",
		"mtu":                   1100,
		"dns_resolvers":         []string{"1.1.1.1", "8.8.8.8"},
		"webrtc_port":           3478,
		"webrtc_alt_ports":      []uint16{3479, 3478},
		"max_peers":             64,
		"allow_private_targets": true,
	}
}

func TestEnrollClientEmitsVerifiableV2Profile(t *testing.T) {
	existing := `[
  {
    "client_id": "old-client",
    "name": "old",
    "public_key": "pk-old",
    "ipv4_cidr": "10.88.0.2/24",
    "ipv6_cidr": "fd88::2/64",
    "issued_at": 1,
    "expires_at": 0,
    "revoked": false,
    "custom_field": "keep-me"
  }
]`
	cfgPath := writeEnrollFixture(t, enrollTestConfig(), existing)

	var out1 bytes.Buffer
	if err := enrollClient(cfgPath, "alice", "pw-one", 0, &out1); err != nil {
		t.Fatalf("enroll alice: %v", err)
	}
	uri1 := strings.TrimSpace(out1.String())
	if strings.Count(strings.TrimSpace(out1.String()), "\n") != 0 || !strings.HasPrefix(uri1, config.URIPrefixV2) {
		t.Fatalf("enroll output is not a single upn://v2 URI: %q", out1.String())
	}
	prof1, err := config.DecryptURI(uri1, "pw-one")
	if err != nil {
		t.Fatalf("DecryptURI: %v", err)
	}
	if prof1.ProfileFormat != config.FormatVersionV2 || prof1.WebRTC == nil {
		t.Fatalf("profile format=%d webrtc=%v", prof1.ProfileFormat, prof1.WebRTC)
	}
	if len(prof1.WebRTC.Endpoints) != 2 {
		t.Fatalf("want 2 endpoints (3478 + alt 3479, duplicate dropped), got %d", len(prof1.WebRTC.Endpoints))
	}
	if prof1.WebRTC.Endpoints[0].Port != 3478 || prof1.WebRTC.Endpoints[1].Port != 3479 {
		t.Fatalf("unexpected endpoint ports: %+v", prof1.WebRTC.Endpoints)
	}
	for _, ep := range prof1.WebRTC.Endpoints {
		if ep.Transport != config.V2TransportDirect || ep.Address != "127.0.0.1" {
			t.Fatalf("unexpected endpoint: %+v", ep)
		}
		if !strings.HasPrefix(ep.DTLSFingerprint, "sha-256:") {
			t.Fatalf("fingerprint not in v2 form: %q", ep.DTLSFingerprint)
		}
	}
	if prof1.MTU != 1100 {
		t.Fatalf("mtu=%d", prof1.MTU)
	}
	if prof1.VPNAddresses.IPv4CIDR != "10.88.0.0/24" || prof1.VPNAddresses.IPv6CIDR != "fd88::3/64" {
		t.Fatalf("vpn addresses: %+v", prof1.VPNAddresses)
	}
	if !prof1.RoutingPolicy.FullTunnel || len(prof1.RoutingPolicy.IncludeCIDRs) != 1 || prof1.RoutingPolicy.IncludeCIDRs[0] != "0.0.0.0/0" {
		t.Fatalf("routing policy: %+v", prof1.RoutingPolicy)
	}
	if prof1.DNSDefaults.Mode != "custom" || prof1.DNSDefaults.PrimaryV4 != "1.1.1.1" || prof1.DNSDefaults.SecondaryV4 != "8.8.8.8" {
		t.Fatalf("dns defaults: %+v", prof1.DNSDefaults)
	}
	payload1, err := config.V2PayloadFromProfile(*prof1)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.VerifyV2Signature(payload1); err != nil {
		t.Fatalf("signature: %v", err)
	}

	// The pin file written next to the certs must match the profile.
	certsDir := filepath.Join(filepath.Dir(cfgPath), "certs")
	pinRaw, err := os.ReadFile(filepath.Join(certsDir, "webrtc.pin"))
	if err != nil {
		t.Fatal(err)
	}
	ident, err := webrtc.LoadOrCreateIdentity(
		filepath.Join(certsDir, "webrtc_dtls_cert.pem"),
		filepath.Join(certsDir, "webrtc_dtls_key.pem"),
		"upn-webrtc-server")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(pinRaw)) != ident.Fingerprint {
		t.Fatalf("pin file %q != %q", strings.TrimSpace(string(pinRaw)), ident.Fingerprint)
	}
	if want := webrtc.FingerprintV2(ident.Fingerprint); prof1.WebRTC.Endpoints[0].DTLSFingerprint != want {
		t.Fatalf("profile fingerprint %q != %q", prof1.WebRTC.Endpoints[0].DTLSFingerprint, want)
	}

	// Second client gets the next free host and keeps the same server identity.
	var out2 bytes.Buffer
	if err := enrollClient(cfgPath, "bob", "pw-two", 0, &out2); err != nil {
		t.Fatalf("enroll bob: %v", err)
	}
	prof2, err := config.DecryptURI(strings.TrimSpace(out2.String()), "pw-two")
	if err != nil {
		t.Fatal(err)
	}
	if prof2.VPNAddresses.IPv6CIDR != "fd88::4/64" {
		t.Fatalf("second client ipv6=%q", prof2.VPNAddresses.IPv6CIDR)
	}
	if prof2.WebRTC.ServerIdentityEd25519 != prof1.WebRTC.ServerIdentityEd25519 {
		t.Fatalf("server identity changed between enrollments")
	}
	if prof2.ProfileID == prof1.ProfileID || prof2.ClientCredentials.AuthToken == prof1.ClientCredentials.AuthToken {
		t.Fatalf("enrollments reused ids or tokens")
	}
	if len(prof2.ClientCredentials.AuthToken) != 48 {
		t.Fatalf("token length %d", len(prof2.ClientCredentials.AuthToken))
	}
	if _, err := hex.DecodeString(prof2.ClientCredentials.AuthToken); err != nil {
		t.Fatalf("token %q is not hex: %v", prof2.ClientCredentials.AuthToken, err)
	}

	// clients.json: old record preserved verbatim, new records parseable by
	// the daemon's narrow struct (with credential_key) and by the Rust wizard.
	rawClients, err := os.ReadFile(filepath.Join(filepath.Dir(cfgPath), "clients.json"))
	if err != nil {
		t.Fatal(err)
	}
	var generic []map[string]any
	if err := json.Unmarshal(rawClients, &generic); err != nil {
		t.Fatal(err)
	}
	if len(generic) != 3 {
		t.Fatalf("want 3 records, got %d", len(generic))
	}
	if generic[0]["custom_field"] != "keep-me" || generic[0]["client_id"] != "old-client" || generic[0]["public_key"] != "pk-old" {
		t.Fatalf("pre-existing record lost fields: %v", generic[0])
	}
	recs, err := loadClientRecords(filepath.Join(filepath.Dir(cfgPath), "clients.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 3 {
		t.Fatalf("loadClientRecords: %d", len(recs))
	}
	for i, prof := range []*config.CanonicalProfile{prof1, prof2} {
		rec := recs[i+1]
		tok := prof.ClientCredentials.AuthToken
		if rec.ClientID != prof.ProfileID {
			t.Fatalf("record %d: id mismatch: %+v", i, rec)
		}
		// auth_token_sha256 stays in the record for auditing, but the daemon
		// itself only needs credential_key.
		if generic[i+1]["auth_token_sha256"] == "" {
			t.Fatalf("record %d: auth_token_sha256 missing", i)
		}
		if rec.CredentialKey != hex.EncodeToString(webrtc.CredentialKey(tok)) {
			t.Fatalf("record %d: credential_key mismatch", i)
		}
		if rec.Revoked {
			t.Fatalf("record %d revoked", i)
		}
		// The daemon's WebRTC registry must accept the token via the stored
		// credential key: the client derives its ICE ufrag from the token and
		// the server looks it up by the key written to clients.json.
		reg := webrtc.NewRegistry()
		key, _ := hex.DecodeString(rec.CredentialKey)
		reg.Set(rec.ClientID, key, rec.Revoked)
		creds := webrtc.DeriveCredentials(rec.ClientID, webrtc.CredentialKey(tok), webrtc.WindowFor(time.Now()))
		if _, ok := reg.Lookup(creds.ServerUfrag); !ok {
			t.Fatalf("record %d: registry does not resolve the client's ICE ufrag", i)
		}
	}
	var cids []string
	for _, rec := range generic[1:] {
		cids = append(cids, rec["ipv4_cidr"].(string))
	}
	if cids[0] != "10.88.0.3/24" || cids[1] != "10.88.0.4/24" {
		t.Fatalf("allocated client cidrs: %v", cids)
	}
	if generic[1]["credential_key"] == "" || generic[1]["name"] != "alice" || generic[1]["public_key"] != "pk-"+prof1.ProfileID {
		t.Fatalf("new record fields: %v", generic[1])
	}
	info, err := os.Stat(filepath.Join(filepath.Dir(cfgPath), "clients.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("clients.json mode %o", info.Mode().Perm())
	}
}

func TestEnrollClientErrors(t *testing.T) {
	cfg := enrollTestConfig()
	cfg["webrtc_port"] = nil
	cfgPath := writeEnrollFixture(t, cfg, "")
	var out bytes.Buffer
	if err := enrollClient(cfgPath, "alice", "pw", 0, &out); err == nil || !strings.Contains(err.Error(), "webrtc_port") {
		t.Fatalf("want webrtc_port error, got %v", err)
	}

	cfgPath = writeEnrollFixture(t, enrollTestConfig(), "")
	if err := enrollClient(cfgPath, "alice", "", 0, &out); err == nil || !strings.Contains(err.Error(), "password") {
		t.Fatalf("want password error, got %v", err)
	}
	if err := enrollClient(cfgPath, "  ", "pw", 0, &out); err == nil {
		t.Fatalf("want name error")
	}
	if err := enrollClient(cfgPath, "a\nb", "pw", 0, &out); err == nil {
		t.Fatalf("want single-line name error")
	}
	if err := enrollClient(filepath.Join(t.TempDir(), "missing.json"), "alice", "pw", 0, &out); err == nil {
		t.Fatalf("want missing config error")
	}

	cfg = enrollTestConfig()
	cfg["public_endpoint"] = "fd88::1"
	cfgPath = writeEnrollFixture(t, cfg, "")
	if err := enrollClient(cfgPath, "alice", "pw", 0, &out); err == nil || !strings.Contains(err.Error(), "IPv6") {
		t.Fatalf("want IPv6 endpoint error, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(cfgPath), "clients.json")); !os.IsNotExist(err) {
		t.Fatalf("failed enrollment must not create clients.json")
	}
}

func TestEnrollClampsMTUAndFallsBackToGatewayDNS(t *testing.T) {
	cfg := enrollTestConfig()
	cfg["mtu"] = 1600
	cfg["dns_resolvers"] = []string{}
	cfg["webrtc_alt_ports"] = []uint16{}
	cfgPath := writeEnrollFixture(t, cfg, "")
	var out bytes.Buffer
	if err := enrollClient(cfgPath, "alice", "pw", 0, &out); err != nil {
		t.Fatal(err)
	}
	prof, err := config.DecryptURI(strings.TrimSpace(out.String()), "pw")
	if err != nil {
		t.Fatal(err)
	}
	if prof.MTU != config.V2MaxMTU {
		t.Fatalf("mtu not clamped: %d", prof.MTU)
	}
	if prof.DNSDefaults.PrimaryV4 != "10.88.0.1" {
		t.Fatalf("dns fallback: %+v", prof.DNSDefaults)
	}
	if len(prof.WebRTC.Endpoints) != 1 {
		t.Fatalf("endpoints: %+v", prof.WebRTC.Endpoints)
	}
}

func TestEnrollAddressHelpers(t *testing.T) {
	gw, err := gatewayOfSubnet("10.88.0.0/24")
	if err != nil || gw != "10.88.0.1" {
		t.Fatalf("gateway %q %v", gw, err)
	}
	if _, _, _, err := subnetHostBounds("10.88.0.1/32"); err == nil {
		t.Fatalf("want error for /32 subnet")
	}
	cidr, host, err := allocateClientIPv4("10.88.0.0/29", map[string]bool{"10.88.0.2": true, "10.88.0.3": true})
	if err != nil || cidr != "10.88.0.4/29" || host != 4 {
		t.Fatalf("allocate: %q %d %v", cidr, host, err)
	}
	if _, _, err := allocateClientIPv4("10.88.0.0/29", map[string]bool{
		"10.88.0.2": true, "10.88.0.3": true, "10.88.0.4": true, "10.88.0.5": true, "10.88.0.6": true,
	}); err == nil {
		t.Fatalf("want exhaustion error")
	}
	v6, err := clientIPv6("fd88::/64", 258)
	if err != nil || v6 != "fd88::102/64" {
		t.Fatalf("ipv6 %q %v", v6, err)
	}
	if _, err := clientIPv6("10.0.0.0/8", 2); err == nil {
		t.Fatalf("want ipv6 family error")
	}
	for in, want := range map[string]string{
		"1.2.3.4":           "1.2.3.4",
		"1.2.3.4:8443":      "1.2.3.4",
		"udp://5.6.7.8":     "5.6.7.8",
		"wss://9.9.9.9:443": "9.9.9.9",
	} {
		got, err := resolvePublicIPv4(in, "")
		if err != nil || got != want {
			t.Fatalf("resolvePublicIPv4(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := resolvePublicIPv4("", ""); err == nil {
		t.Fatalf("want empty endpoint error")
	}
}

func TestUUIDv4Shape(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 32; i++ {
		id := newUUIDv4()
		if len(id) != 36 || id[14] != '4' || !strings.Contains("89ab", string(id[19])) {
			t.Fatalf("bad uuid %q", id)
		}
		if seen[id] {
			t.Fatalf("duplicate uuid %q", id)
		}
		seen[id] = true
	}
}

// M5: -client-expires-days puts expires_at on both the client record and the
// signed profile, so the client and the server agree on when it stops working.
func TestEnrollClientExpiryDays(t *testing.T) {
	cfgPath := writeEnrollFixture(t, enrollTestConfig(), "[]")
	var out bytes.Buffer
	before := time.Now().Unix()
	if err := enrollClient(cfgPath, "alice", "pw", 7, &out); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	after := time.Now().Unix()
	prof, err := config.DecryptURI(strings.TrimSpace(out.String()), "pw")
	if err != nil {
		t.Fatalf("DecryptURI: %v", err)
	}
	const week = 7 * 24 * 60 * 60
	if prof.ExpiresAt < before+week || prof.ExpiresAt > after+week {
		t.Fatalf("profile expires_at = %d, want about now+7d (%d..%d)", prof.ExpiresAt, before+week, after+week)
	}
	recs, err := loadClientRecords(filepath.Join(filepath.Dir(cfgPath), "clients.json"))
	if err != nil {
		t.Fatalf("loadClientRecords: %v", err)
	}
	if len(recs) != 1 || recs[0].ExpiresAt != prof.ExpiresAt {
		t.Fatalf("client records = %+v, want one record with expires_at %d", recs, prof.ExpiresAt)
	}
	if recs[0].CredentialKey == "" {
		t.Fatal("client record has no credential_key")
	}
	// Without the flag the client never expires.
	out.Reset()
	if err := enrollClient(cfgPath, "bob", "pw", 0, &out); err != nil {
		t.Fatalf("enroll bob: %v", err)
	}
	prof2, err := config.DecryptURI(strings.TrimSpace(out.String()), "pw")
	if err != nil {
		t.Fatalf("DecryptURI bob: %v", err)
	}
	if prof2.ExpiresAt != 0 {
		t.Fatalf("bob expires_at = %d, want 0", prof2.ExpiresAt)
	}
}
