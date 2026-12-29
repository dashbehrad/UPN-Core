package config

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// The v1 (Argon2id + XChaCha20-Poly1305, upn://v1/...) profile format was
// removed in M8. These tests pin the rejection behaviour: every v1 entry
// point must return ErrLegacyProfile with the "reissue from server" message.
func TestV1ProfileIsRejectedWithReissueMessage(t *testing.T) {
	// A structurally valid v1 envelope: the client must not even try to
	// decrypt it, so the password and contents are irrelevant.
	env := EncryptedEnvelope{
		Version: FormatVersion,
		KDF:     "argon2id",
		Argon2: Argon2Params{
			MemoryKiB:   65536,
			Iterations:  3,
			Parallelism: 1,
			SaltB64:     base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef")),
		},
		AEAD:          "xchacha20-poly1305",
		NonceB64:      base64.RawURLEncoding.EncodeToString(make([]byte, 24)),
		CiphertextB64: base64.RawURLEncoding.EncodeToString(make([]byte, 64)),
	}
	envBytes, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	uri := URIPrefix + base64.RawURLEncoding.EncodeToString(envBytes)

	_, err = DecryptURI(uri, "whatever")
	if !errors.Is(err, ErrLegacyProfile) {
		t.Fatalf("DecryptURI(v1) error = %v, want ErrLegacyProfile", err)
	}
	if !errors.Is(err, ErrReimportV2) {
		t.Fatalf("ErrLegacyProfile must alias ErrReimportV2: %v", err)
	}
	msg := err.Error()
	for _, want := range []string{"upn://v1", "no longer supported", "reissue", "upn://v2", "server"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("v1 rejection message %q missing %q", msg, want)
		}
	}

	// A bare prefix and a truncated payload are v1 too: same message.
	for _, short := range []string{"upn://v1/", "upn://v1/notbase64!!"} {
		if _, err := DecryptURI(short, "whatever"); !errors.Is(err, ErrLegacyProfile) {
			t.Fatalf("DecryptURI(%q) error = %v, want ErrLegacyProfile", short, err)
		}
	}

	// Non-upn input stays an invalid-URI error, not a v1 migration message.
	if _, err := DecryptURI("https://example.com", "whatever"); !errors.Is(err, ErrInvalidURI) {
		t.Fatalf("DecryptURI(https) error = %v, want ErrInvalidURI", err)
	}
}

func TestValidateProfileRejectsV1Profile(t *testing.T) {
	// A v1 profile has no webrtc block, server identity or signature.
	p := CanonicalProfile{
		AllowedTransports: []string{"tcp_tls"},
		ClientCredentials: ClientCredentials{ClientID: "client-test-01", AuthToken: "tok"},
		MTU:               1380,
		ProfileID:         "11111111-2222-3333-4444-555555555555",
		ProfileName:       "Old Gateway",
		ProtocolVersion:   ProtocolVersion,
		ServerEndpoints:   []string{"vpn.upn.example:8443"},
	}
	err := ValidateProfile(&p)
	if !errors.Is(err, ErrLegacyProfile) {
		t.Fatalf("ValidateProfile(v1) error = %v, want ErrLegacyProfile", err)
	}
	if !strings.Contains(err.Error(), "reissue") {
		t.Fatalf("message %q should tell the user to reissue the profile", err.Error())
	}

	// CanonicalBytes of a v1 profile fails for the same reason (no signed v2
	// payload to derive an identity from).
	if _, err := CanonicalBytes(p); err == nil {
		t.Fatal("CanonicalBytes(v1) succeeded, want an error")
	}
}
