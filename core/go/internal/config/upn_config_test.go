package config

import (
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
