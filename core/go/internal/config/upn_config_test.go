package config

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func sampleTestProfile() CanonicalProfile {
	return CanonicalProfile{
		AllowedTransports: []string{"quic", "tcp_tls"},
		ClientCredentials: ClientCredentials{
			ClientID:  "client-test-01",
			PublicKey: "pk-test-01",
			AuthToken: "tok-test-01",
		},
		DNSDefaults: DNSDefaults{
			Mode:        "custom",
			PrimaryV4:   "1.1.1.1",
			SecondaryV4: "9.9.9.9",
			PrimaryV6:   "2606:4700:4700::1111",
			SecondaryV6: "",
		},
		ExitNodeAllowed: true,
		ExpiresAt:       0,
		IssuedAt:        1735689600,
		Metadata: ProfileMetadata{
			Issuer: "upn-test-server",
			Notes:  "cross-lang-vector",
		},
		MTU:             1380,
		PeerIdentity:    "peer-gateway-01",
		ProfileID:       "11111111-2222-3333-4444-555555555555",
		ProfileName:     "Tehran Gateway",
		ProtocolVersion: 1,
		RelayEndpoints:  []string{"relay.upn.example:443"},
		RoutingPolicy: RoutingPolicy{
			FullTunnel:   true,
			IncludeCIDRs: []string{"0.0.0.0/0"},
			ExcludeCIDRs: []string{"192.168.0.0/16"},
		},
		ServerEndpoints: []string{"vpn.upn.example:8443"},
		VPNAddresses: VPNAddresses{
			IPv4CIDR: "10.88.0.2/24",
			IPv6CIDR: "fd88::2/64",
		},
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	p := sampleTestProfile()
	uri, err := EncryptProfile(p, "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("EncryptProfile failed: %v", err)
	}
	if !strings.HasPrefix(uri, URIPrefix) {
		t.Fatalf("expected prefix %s, got %s", URIPrefix, uri)
	}

	got, err := DecryptURI(uri, "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("DecryptURI failed: %v", err)
	}
	if got.ProfileID != p.ProfileID || got.ProfileName != p.ProfileName {
		t.Fatalf("profile mismatch: got %+v", got)
	}
	if len(got.Metadata.FingerprintSHA256) != 64 {
		t.Fatalf("expected 64-char sha256 fingerprint, got %q", got.Metadata.FingerprintSHA256)
	}
}

func TestRejectWrongPasswordAndTampering(t *testing.T) {
	p := sampleTestProfile()
	uri, err := EncryptProfile(p, "my-secret-pass")
	if err != nil {
		t.Fatalf("EncryptProfile failed: %v", err)
	}

	if _, err := DecryptURI(uri, "wrong-pass"); err == nil {
		t.Fatal("expected error for wrong password")
	}

	// Tamper last character of URI
	tampered := uri[:len(uri)-1]
	if uri[len(uri)-1] == 'A' {
		tampered += "B"
	} else {
		tampered += "A"
	}
	if _, err := DecryptURI(tampered, "my-secret-pass"); err == nil {
		t.Fatal("expected error for tampered URI")
	}

	// Invalid prefix
	if _, err := DecryptURI("https://example.com", "my-secret-pass"); err == nil {
		t.Fatal("expected error for non-upn URI")
	}
}

func TestFixedVectorFingerprintDeterminism(t *testing.T) {
	p := sampleTestProfile()
	salt := []byte("0123456789abcdef")
	nonce := []byte("0123456789abcdefghijklmn")
	uri, err := EncryptProfileWithParams(p, "vector-pass", 16384, 1, 1, salt, nonce)
	if err != nil {
		t.Fatalf("EncryptProfileWithParams failed: %v", err)
	}
	got, err := DecryptURI(uri, "vector-pass")
	if err != nil {
		t.Fatalf("DecryptURI failed: %v", err)
	}
	fp1, _ := ComputeFingerprint(p)
	fp2, _ := ComputeFingerprint(*got)
	if fp1 != fp2 {
		t.Fatalf("fingerprint not deterministic: %s != %s", fp1, fp2)
	}
	t.Logf("VECTOR_FINGERPRINT=%s", fp1)
	t.Logf("VECTOR_URI=%s", uri)
}

func TestCanonicalBytesDoesNotHTMLEscape(t *testing.T) {
	p := sampleTestProfile()
	p.Metadata.Notes = `a <b> & "c" </b>`
	raw, err := CanonicalBytes(p)
	if err != nil {
		t.Fatalf("CanonicalBytes: %v", err)
	}
	if !strings.Contains(string(raw), `a <b> & \"c\" </b>`) {
		t.Fatalf("canonical bytes HTML-escaped the payload: %s", raw)
	}
	if strings.Contains(string(raw), `\u003c`) || strings.Contains(string(raw), `\u0026`) {
		t.Fatalf("canonical bytes contain HTML escapes: %s", raw)
	}
	// The encrypted roundtrip must keep the same bytes and fingerprint.
	uri, err := EncryptProfile(p, "html-pass")
	if err != nil {
		t.Fatalf("EncryptProfile: %v", err)
	}
	got, err := DecryptURI(uri, "html-pass")
	if err != nil {
		t.Fatalf("DecryptURI: %v", err)
	}
	fp1, _ := ComputeFingerprint(p)
	fp2, _ := ComputeFingerprint(*got)
	if fp1 != fp2 {
		t.Fatalf("fingerprint changed after roundtrip: %s != %s", fp1, fp2)
	}
	if got.Metadata.Notes != p.Metadata.Notes {
		t.Fatalf("notes = %q, want %q", got.Metadata.Notes, p.Metadata.Notes)
	}
}

func TestServerPinValidationAndRoundTrip(t *testing.T) {
	pin := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xAB}, 32))
	p := sampleTestProfile()
	p.ServerPin = pin
	uri, err := EncryptProfile(p, "pin-pass")
	if err != nil {
		t.Fatalf("EncryptProfile: %v", err)
	}
	got, err := DecryptURI(uri, "pin-pass")
	if err != nil {
		t.Fatalf("DecryptURI: %v", err)
	}
	if got.ServerPin != pin {
		t.Fatalf("server_pin = %q, want %q", got.ServerPin, pin)
	}
	raw, err := CanonicalBytes(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"server_pin":"`+pin+`"`) {
		t.Fatalf("canonical bytes missing server_pin: %s", raw)
	}
	// A profile without a pin must not serialise the field at all.
	withoutPin := sampleTestProfile()
	rawWithout, err := CanonicalBytes(withoutPin)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawWithout), "server_pin") {
		t.Fatalf("empty server_pin must be omitted: %s", rawWithout)
	}

	bad := []string{
		"not-base64!!",
		base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 16)),
		base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 31)),
	}
	for _, badPin := range bad {
		q := sampleTestProfile()
		q.ServerPin = badPin
		if err := ValidateProfile(&q); err == nil {
			t.Fatalf("ValidateProfile accepted malformed pin %q", badPin)
		}
	}
}
