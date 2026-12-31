package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

const testFingerprint = "sha-256:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"

func testV2Payload(t *testing.T) (V2ProfilePayload, ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	p := V2ProfilePayload{
		ProtocolVersion: ProtocolVersionV2,
		ProfileID:       "v2-profile-1",
		ProfileName:     "Lab v2",
		IssuedAt:        now.Add(-time.Hour).Unix(),
		ExpiresAt:       now.Add(24 * time.Hour).Unix(),
		ServerEndpoints: []WebRTCEndpoint{
			{Transport: V2TransportDirect, Address: "203.0.113.7", Port: 3478, DTLSFingerprint: testFingerprint},
			{Transport: V2TransportDirect, Address: "203.0.113.8", Port: 3479, DTLSFingerprint: "sha-256 " + strings.TrimPrefix(testFingerprint, "sha-256:")},
		},
		ClientCredentials: V2ClientCredentials{ClientID: "alice", AuthToken: strings.Repeat("ab", 24)},
		MTU:               1120,
		RoutingPolicy:     RoutingPolicy{FullTunnel: true},
		DNSDefaults:       DNSDefaults{Mode: "tunnel", PrimaryV4: "10.88.0.1"},
		VPNAddresses:      VPNAddresses{IPv4CIDR: "10.88.0.0/24"},
	}
	if err := SignV2Profile(&p, priv); err != nil {
		t.Fatalf("sign: %v", err)
	}
	return p, priv
}

func encryptV2Small(t *testing.T, p V2ProfilePayload, password string) string {
	t.Helper()
	salt := make([]byte, 16)
	nonce := make([]byte, 24)
	for i := range salt {
		salt[i] = byte(i + 1)
	}
	for i := range nonce {
		nonce[i] = byte(i + 101)
	}
	uri, err := EncryptProfileV2WithParams(p, password, 16384, 1, 1, salt, nonce)
	if err != nil {
		t.Fatalf("encrypt v2: %v", err)
	}
	return uri
}

func TestV2EncryptDecryptRoundTrip(t *testing.T) {
	payload, _ := testV2Payload(t)
	uri := encryptV2Small(t, payload, "correct horse")
	if !strings.HasPrefix(uri, "upn://v2/") {
		t.Fatalf("uri prefix: %q", uri[:20])
	}
	prof, err := DecryptURI(uri, "correct horse")
	if err != nil {
		t.Fatalf("decrypt v2: %v", err)
	}
	if !prof.IsV2() || prof.ProfileFormat != FormatVersionV2 {
		t.Fatalf("profile not marked v2: format=%d webrtc=%v", prof.ProfileFormat, prof.WebRTC)
	}
	if len(prof.WebRTC.Endpoints) != 2 {
		t.Fatalf("endpoints: %d", len(prof.WebRTC.Endpoints))
	}
	if prof.WebRTC.Endpoints[0].Address != "203.0.113.7" || prof.WebRTC.Endpoints[0].Port != 3478 {
		t.Fatalf("endpoint[0] = %+v", prof.WebRTC.Endpoints[0])
	}
	if prof.MTU != 1120 {
		t.Fatalf("mtu = %d", prof.MTU)
	}
	if prof.ClientCredentials.ClientID != "alice" || len(prof.ClientCredentials.AuthToken) != 48 {
		t.Fatalf("credentials lost: %+v", prof.ClientCredentials)
	}
	if prof.ProtocolVersion != 1 || len(prof.AllowedTransports) != 1 || prof.AllowedTransports[0] != "webrtc" {
		t.Fatalf("v1-compatible fields: proto=%d transports=%v", prof.ProtocolVersion, prof.AllowedTransports)
	}
	if len(prof.ServerEndpoints) != 2 || prof.ServerEndpoints[0] != "203.0.113.7:3478" {
		t.Fatalf("server_endpoints = %v", prof.ServerEndpoints)
	}
	// Fingerprint is the SHA-256 of the signed payload (signature excluded) and
	// stays stable across a re-encryption of the same payload.
	wantFP, err := V2FingerprintSHA256(payload)
	if err != nil {
		t.Fatal(err)
	}
	if prof.Metadata.FingerprintSHA256 != wantFP {
		t.Fatalf("fingerprint = %s want %s", prof.Metadata.FingerprintSHA256, wantFP)
	}
	uri2 := encryptV2Small(t, payload, "another pass")
	prof2, err := DecryptURI(uri2, "another pass")
	if err != nil {
		t.Fatal(err)
	}
	if prof2.Metadata.FingerprintSHA256 != wantFP {
		t.Fatalf("fingerprint changed across re-encryption")
	}
	// Re-validating a decoded v2 profile keeps working (store import path).
	if err := ValidateProfile(prof); err != nil {
		t.Fatalf("ValidateProfile(v2): %v", err)
	}
	// The canonical bytes are the signed payload: mutating a field invalidates
	// the signature check.
	tampered := *prof
	webrtcCopy := *prof.WebRTC
	tampered.WebRTC = &webrtcCopy
	tampered.WebRTC.Endpoints = append([]WebRTCEndpoint(nil), prof.WebRTC.Endpoints...)
	tampered.WebRTC.Endpoints[0].Port = 9999
	if err := ValidateProfile(&tampered); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("tampered port: err = %v, want ErrSignatureInvalid", err)
	}
}

func TestV2RejectsWrongPasswordAndTampering(t *testing.T) {
	payload, _ := testV2Payload(t)
	uri := encryptV2Small(t, payload, "secret-pass")

	if _, err := DecryptURI(uri, "wrong-pass"); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("wrong password: err = %v, want ErrDecryptionFailed", err)
	}

	// Flip one ciphertext byte: AEAD must reject it.
	raw := strings.TrimPrefix(uri, URIPrefixV2)
	envBytes, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		t.Fatal(err)
	}
	var env EncryptedEnvelope
	if err := json.Unmarshal(envBytes, &env); err != nil {
		t.Fatal(err)
	}
	ct, err := base64.RawURLEncoding.DecodeString(env.CiphertextB64)
	if err != nil {
		t.Fatal(err)
	}
	ct[len(ct)/2] ^= 0x01
	env.CiphertextB64 = base64.RawURLEncoding.EncodeToString(ct)
	badEnv, _ := json.Marshal(env)
	if _, err := DecryptURI(URIPrefixV2+base64.RawURLEncoding.EncodeToString(badEnv), "secret-pass"); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("flipped ciphertext: err = %v, want ErrDecryptionFailed", err)
	}

	// A validly sealed envelope whose plaintext payload was modified (valid
	// AEAD, broken Ed25519 signature) must be rejected with ErrSignatureInvalid.
	// Re-seal the modified payload with the same parameters via the test's
	// own knowledge of the envelope format is not possible through
	// EncryptProfileV2 (it re-verifies), so tamper the signed payload directly.
	mod := payload
	mod.ProfileName = "renamed by attacker"
	if err := VerifyV2Signature(mod); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("modified payload signature: err = %v, want ErrSignatureInvalid", err)
	}
	if _, err := ProfileFromV2(mod); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("ProfileFromV2(modified): err = %v", err)
	}
}

func TestV2EnvelopeVersionAndPrefix(t *testing.T) {
	payload, _ := testV2Payload(t)
	uri := encryptV2Small(t, payload, "pw")
	raw := strings.TrimPrefix(uri, URIPrefixV2)
	envBytes, _ := base64.RawURLEncoding.DecodeString(raw)
	var env EncryptedEnvelope
	_ = json.Unmarshal(envBytes, &env)
	env.Version = 1
	bad, _ := json.Marshal(env)
	if _, err := DecryptURI(URIPrefixV2+base64.RawURLEncoding.EncodeToString(bad), "pw"); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("v2 prefix with version 1 envelope: err = %v", err)
	}

	// A upn://v1 URI is no longer decrypted at all (M8): it gets the reissue
	// message regardless of its contents.
	v1Env, _ := json.Marshal(EncryptedEnvelope{Version: FormatVersion, KDF: "argon2id", AEAD: "xchacha20-poly1305"})
	if _, err := DecryptURI(URIPrefix+base64.RawURLEncoding.EncodeToString(v1Env), "pw"); !errors.Is(err, ErrLegacyProfile) {
		t.Fatalf("v1 URI: err = %v, want ErrLegacyProfile", err)
	}
}

func TestV2ValidationRejects(t *testing.T) {
	base, priv := testV2Payload(t)
	cases := []struct {
		name   string
		mutate func(*V2ProfilePayload)
	}{
		{"dns name address", func(p *V2ProfilePayload) { p.ServerEndpoints[0].Address = "vpn.example.com" }},
		{"ipv6 address", func(p *V2ProfilePayload) { p.ServerEndpoints[0].Address = "2001:db8::1" }},
		{"port zero", func(p *V2ProfilePayload) { p.ServerEndpoints[0].Port = 0 }},
		{"port too big", func(p *V2ProfilePayload) { p.ServerEndpoints[0].Port = 70000 }},
		{"bad fingerprint", func(p *V2ProfilePayload) { p.ServerEndpoints[0].DTLSFingerprint = "sha-256:zz:00" }},
		{"wrong transport", func(p *V2ProfilePayload) { p.ServerEndpoints[0].Transport = "tcp" }},
		{"mtu 1501", func(p *V2ProfilePayload) { p.MTU = 1501 }},
		{"mtu 1099", func(p *V2ProfilePayload) { p.MTU = 1099 }},
		{"mtu 1000", func(p *V2ProfilePayload) { p.MTU = 1000 }},
		{"expired", func(p *V2ProfilePayload) { p.ExpiresAt = time.Now().Add(-time.Minute).Unix() }},
		{"wrong protocol_version", func(p *V2ProfilePayload) { p.ProtocolVersion = "1" }},
		{"no endpoints", func(p *V2ProfilePayload) { p.ServerEndpoints = nil }},
		{"no credentials", func(p *V2ProfilePayload) { p.ClientCredentials.AuthToken = "" }},
		{"no profile id", func(p *V2ProfilePayload) { p.ProfileID = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := base
			p.ServerEndpoints = append([]WebRTCEndpoint(nil), base.ServerEndpoints...)
			tc.mutate(&p)
			// Signing validates first, so sign the mutated payload only if it is
			// structurally valid; otherwise validation is what we assert.
			err := SignV2Profile(&p, priv)
			if err == nil {
				err = VerifyV2Signature(p)
			}
			if err == nil {
				_, err = ProfileFromV2(p)
			}
			if err == nil {
				t.Fatalf("%s: accepted", tc.name)
			}
			if !errors.Is(err, ErrInvalidProfile) && !errors.Is(err, ErrUnsupportedVersion) {
				t.Fatalf("%s: err = %v, want ErrInvalidProfile/ErrUnsupportedVersion", tc.name, err)
			}
		})
	}

	// "sha-256:AB:.." and "sha-256 AB:.." are both accepted.
	for _, fp := range []string{
		"sha-256:" + strings.TrimPrefix(testFingerprint, "sha-256:"),
		"sha-256 " + strings.TrimPrefix(testFingerprint, "sha-256:"),
		strings.ToLower(testFingerprint),
	} {
		p := base
		p.ServerEndpoints = []WebRTCEndpoint{{Transport: V2TransportDirect, Address: "203.0.113.7", Port: 3478, DTLSFingerprint: fp}}
		if err := SignV2Profile(&p, priv); err != nil {
			t.Fatalf("fingerprint %q rejected: %v", fp, err)
		}
	}
}

func TestV2SigningBytesStableAcrossReserialize(t *testing.T) {
	payload, _ := testV2Payload(t)
	b1, err := V2SigningBytes(payload)
	if err != nil {
		t.Fatal(err)
	}
	// Round trip through JSON (as a decrypted plaintext would be) and check the
	// signature still verifies and the canonical bytes are identical.
	raw, _ := json.Marshal(payload)
	var back V2ProfilePayload
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	b2, err := V2SigningBytes(back)
	if err != nil {
		t.Fatal(err)
	}
	if string(b1) != string(b2) {
		t.Fatalf("signing bytes not stable:\n%s\n%s", b1, b2)
	}
	if err := VerifyV2Signature(back); err != nil {
		t.Fatalf("verify after JSON round trip: %v", err)
	}
	if strings.Contains(string(b1), "signature") {
		t.Fatalf("signing bytes contain the signature field: %s", b1)
	}
}

// The v2 profile MTU range is 1100..1500 with 1280 as the default: both ends
// are accepted, anything outside is rejected.
func TestV2MTUBounds(t *testing.T) {
	if V2MinMTU != 1100 || V2MaxMTU != 1500 || V2DefaultMTU != 1280 {
		t.Fatalf("MTU bounds = %d..%d (default %d), want 1100..1500 (default 1280)", V2MinMTU, V2MaxMTU, V2DefaultMTU)
	}
	base, priv := testV2Payload(t)
	for _, mtu := range []uint16{1100, 1150, 1280, 1380, 1500} {
		p := base
		p.MTU = mtu
		if err := SignV2Profile(&p, priv); err != nil {
			t.Fatalf("mtu %d: SignV2Profile: %v", mtu, err)
		}
		if _, err := ProfileFromV2(p); err != nil {
			t.Fatalf("mtu %d: ProfileFromV2: %v", mtu, err)
		}
	}
	for _, mtu := range []uint16{0, 1099, 1501, 2000} {
		p := base
		p.MTU = mtu
		if err := SignV2Profile(&p, priv); !errors.Is(err, ErrInvalidProfile) {
			t.Fatalf("mtu %d: err = %v, want ErrInvalidProfile", mtu, err)
		}
	}
}
