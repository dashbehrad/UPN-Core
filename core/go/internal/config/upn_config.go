package config

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	URIPrefix       = "upn://v1/"
	MaxURILength    = 1048576 // 1 MiB
	FormatVersion   = 1
	ProtocolVersion = 1

	DefaultMemoryKiB   = 65536
	DefaultIterations  = 3
	DefaultParallelism = 1

	MinMemoryKiB   = 16384
	MaxMemoryKiB   = 262144
	MinIterations  = 1
	MaxIterations  = 10
	MinParallelism = 1
	MaxParallelism = 4
	MinSaltLen     = 16
	MaxSaltLen     = 32
)

var (
	ErrInvalidURI          = errors.New("invalid UPN configuration URI")
	ErrUnsupportedVersion  = errors.New("unsupported configuration version")
	ErrInvalidEnvelope     = errors.New("invalid encryption envelope")
	ErrDecryptionFailed    = errors.New("configuration decryption failed")
	ErrInvalidProfile      = errors.New("invalid configuration profile")
	ErrFingerprintMismatch = errors.New("configuration SHA-256 fingerprint mismatch")
)

type ClientCredentials struct {
	ClientID  string `json:"client_id"`
	PublicKey string `json:"public_key"`
	AuthToken string `json:"auth_token"`
}

type DNSDefaults struct {
	Mode        string `json:"mode"` // "auto" | "custom"
	PrimaryV4   string `json:"primary_v4"`
	SecondaryV4 string `json:"secondary_v4"`
	PrimaryV6   string `json:"primary_v6"`
	SecondaryV6 string `json:"secondary_v6"`
}

type ProfileMetadata struct {
	FingerprintSHA256 string `json:"fingerprint_sha256"`
	Issuer            string `json:"issuer"`
	Notes             string `json:"notes"`
}

type RoutingPolicy struct {
	FullTunnel   bool     `json:"full_tunnel"`
	IncludeCIDRs []string `json:"include_cidrs"`
	ExcludeCIDRs []string `json:"exclude_cidrs"`
}

type VPNAddresses struct {
	IPv4CIDR string `json:"ipv4_cidr"`
	IPv6CIDR string `json:"ipv6_cidr"`
}

// CanonicalProfile uses alphabetical field ordering in JSON tags to guarantee
// deterministic canonical serialization across Go and Rust.
type CanonicalProfile struct {
	AllowedTransports []string          `json:"allowed_transports"`
	ClientCredentials ClientCredentials `json:"client_credentials"`
	DNSDefaults       DNSDefaults       `json:"dns_defaults"`
	ExitNodeAllowed   bool              `json:"exit_node_allowed"`
	ExpiresAt         int64             `json:"expires_at"`
	IssuedAt          int64             `json:"issued_at"`
	Metadata          ProfileMetadata   `json:"metadata"`
	MTU               uint16            `json:"mtu"`
	PeerIdentity      string            `json:"peer_identity"`
	// ProfileFormat is 2 for profiles decoded from upn://v2; empty/1 is the
	// legacy v1 format. omitempty keeps the v1 canonical bytes unchanged.
	ProfileFormat   uint32        `json:"profile_format,omitempty"`
	ProfileID       string        `json:"profile_id"`
	ProfileName     string        `json:"profile_name"`
	ProtocolVersion uint32        `json:"protocol_version"`
	RelayEndpoints  []string      `json:"relay_endpoints"`
	RoutingPolicy   RoutingPolicy `json:"routing_policy"`
	ServerEndpoints []string      `json:"server_endpoints"`
	// ServerPin is the base64 (standard, padded) SHA-256 digest of the server
	// certificate's DER SubjectPublicKeyInfo. Clients refuse to talk to a server
	// whose certificate does not match this pin. It is optional in the schema so
	// profiles issued before pinning existed still decode, but the transport
	// fails closed when it is missing. Field order is alphabetical to match the
	// Rust canonical serializer: server_endpoints < server_pin < vpn_addresses.
	ServerPin    string       `json:"server_pin,omitempty"`
	VPNAddresses VPNAddresses `json:"vpn_addresses"`
	// WebRTC is present only for upn://v2 profiles (WebRTC Direct endpoints,
	// server Ed25519 identity and signature). nil for v1 profiles.
	WebRTC *WebRTCProfile `json:"webrtc,omitempty"`
}

type Argon2Params struct {
	MemoryKiB   uint32 `json:"memory_kib"`
	Iterations  uint32 `json:"iterations"`
	Parallelism uint8  `json:"parallelism"`
	SaltB64     string `json:"salt_b64"`
}

type EncryptedEnvelope struct {
	Version       uint32       `json:"version"`
	KDF           string       `json:"kdf"`
	Argon2        Argon2Params `json:"argon2"`
	AEAD          string       `json:"aead"`
	NonceB64      string       `json:"nonce_b64"`
	CiphertextB64 string       `json:"ciphertext_b64"`
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func ensureNonNilSlices(p *CanonicalProfile) {
	if p.AllowedTransports == nil {
		p.AllowedTransports = []string{}
	}
	if p.RelayEndpoints == nil {
		p.RelayEndpoints = []string{}
	}
	if p.ServerEndpoints == nil {
		p.ServerEndpoints = []string{}
	}
	if p.RoutingPolicy.IncludeCIDRs == nil {
		p.RoutingPolicy.IncludeCIDRs = []string{}
	}
	if p.RoutingPolicy.ExcludeCIDRs == nil {
		p.RoutingPolicy.ExcludeCIDRs = []string{}
	}
}

// marshalCanonical encodes JSON without HTML escaping so Go and serde_json
// produce identical bytes for values containing '<', '>' or '&'.
func marshalCanonical(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// CanonicalBytes produces deterministic compact JSON with metadata.fingerprint_sha256 cleared.
func CanonicalBytes(p CanonicalProfile) ([]byte, error) {
	if p.WebRTC != nil {
		// A v2 profile's identity is the signed payload itself (§3.1).
		payload, err := V2PayloadFromProfile(p)
		if err != nil {
			return nil, err
		}
		return V2SigningBytes(payload)
	}
	ensureNonNilSlices(&p)
	p.Metadata.FingerprintSHA256 = ""
	return marshalCanonical(p)
}

// ComputeFingerprint returns the lowercase 64-char SHA-256 hex digest of CanonicalBytes(p).
func ComputeFingerprint(p CanonicalProfile) (string, error) {
	b, err := CanonicalBytes(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func ValidateProfile(p *CanonicalProfile) error {
	if p == nil {
		return ErrInvalidProfile
	}
	if p.ProtocolVersion != ProtocolVersion {
		return fmt.Errorf("%w: protocol_version=%d", ErrUnsupportedVersion, p.ProtocolVersion)
	}
	if strings.TrimSpace(p.ProfileID) == "" || strings.TrimSpace(p.ProfileName) == "" {
		return fmt.Errorf("%w: missing profile_id or profile_name", ErrInvalidProfile)
	}
	if len(p.ServerEndpoints) == 0 {
		return fmt.Errorf("%w: at least one server_endpoint is required", ErrInvalidProfile)
	}
	if len(p.AllowedTransports) == 0 {
		return fmt.Errorf("%w: at least one allowed_transport is required", ErrInvalidProfile)
	}
	if p.MTU < 576 || p.MTU > 9000 {
		return fmt.Errorf("%w: mtu out of range (576..9000)", ErrInvalidProfile)
	}
	if p.ExpiresAt > 0 && p.ExpiresAt < time.Now().Unix() {
		return fmt.Errorf("%w: profile expired", ErrInvalidProfile)
	}
	if p.ServerPin != "" {
		decoded, err := base64.StdEncoding.DecodeString(p.ServerPin)
		if err != nil || len(decoded) != sha256.Size {
			return fmt.Errorf("%w: server_pin must be base64 of a 32-byte SHA-256 digest", ErrInvalidProfile)
		}
	}
	if p.WebRTC != nil {
		return validateWebRTCProfile(p)
	}
	return nil
}

func buildAAD(env *EncryptedEnvelope) []byte {
	s := fmt.Sprintf("upn-config-v1|%s|%d|%d|%d|%s|%s|%s",
		env.KDF,
		env.Argon2.MemoryKiB,
		env.Argon2.Iterations,
		env.Argon2.Parallelism,
		env.Argon2.SaltB64,
		env.AEAD,
		env.NonceB64,
	)
	return []byte(s)
}

func EncryptProfile(p CanonicalProfile, password string) (string, error) {
	if password == "" {
		return "", errors.New("export password must not be empty")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return EncryptProfileWithParams(p, password, DefaultMemoryKiB, DefaultIterations, DefaultParallelism, salt, nonce)
}

// EncryptProfileWithParams allows deterministic test vectors while production uses EncryptProfile.
func EncryptProfileWithParams(
	p CanonicalProfile,
	password string,
	memoryKiB uint32,
	iterations uint32,
	parallelism uint8,
	salt []byte,
	nonce []byte,
) (string, error) {
	if err := ValidateProfile(&p); err != nil {
		return "", err
	}
	fp, err := ComputeFingerprint(p)
	if err != nil {
		return "", err
	}
	ensureNonNilSlices(&p)
	p.Metadata.FingerprintSHA256 = fp

	plaintext, err := marshalCanonical(p)
	if err != nil {
		return "", err
	}
	defer zeroBytes(plaintext)

	env := EncryptedEnvelope{
		Version: FormatVersion,
		KDF:     "argon2id",
		Argon2: Argon2Params{
			MemoryKiB:   memoryKiB,
			Iterations:  iterations,
			Parallelism: parallelism,
			SaltB64:     base64.RawURLEncoding.EncodeToString(salt),
		},
		AEAD:     "xchacha20-poly1305",
		NonceB64: base64.RawURLEncoding.EncodeToString(nonce),
	}

	key := argon2.IDKey([]byte(password), salt, iterations, memoryKiB, parallelism, chacha20poly1305.KeySize)
	defer zeroBytes(key)

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return "", err
	}
	aad := buildAAD(&env)
	ciphertext := aead.Seal(nil, nonce, plaintext, aad)
	env.CiphertextB64 = base64.RawURLEncoding.EncodeToString(ciphertext)

	envBytes, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	return URIPrefix + base64.RawURLEncoding.EncodeToString(envBytes), nil
}

func DecryptURI(uri string, password string) (*CanonicalProfile, error) {
	uri = strings.TrimSpace(uri)
	if len(uri) > MaxURILength {
		return nil, fmt.Errorf("%w: URI exceeds maximum length", ErrInvalidURI)
	}
	if !strings.HasPrefix(uri, "upn://") {
		return nil, fmt.Errorf("%w: missing upn:// prefix", ErrInvalidURI)
	}
	if strings.HasPrefix(uri, URIPrefixV2) {
		return decryptURIV2(uri, password)
	}
	if !strings.HasPrefix(uri, URIPrefix) {
		return nil, fmt.Errorf("%w: expected v1 URI", ErrUnsupportedVersion)
	}
	rawB64 := strings.TrimPrefix(uri, URIPrefix)
	if rawB64 == "" {
		return nil, fmt.Errorf("%w: empty payload", ErrInvalidURI)
	}
	envBytes, err := base64.RawURLEncoding.DecodeString(rawB64)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64url envelope", ErrInvalidURI)
	}
	var env EncryptedEnvelope
	if err := json.Unmarshal(envBytes, &env); err != nil {
		return nil, fmt.Errorf("%w: malformed envelope JSON", ErrInvalidEnvelope)
	}
	if env.Version != FormatVersion {
		return nil, fmt.Errorf("%w: envelope version %d", ErrUnsupportedVersion, env.Version)
	}
	if env.KDF != "argon2id" || env.AEAD != "xchacha20-poly1305" {
		return nil, fmt.Errorf("%w: unsupported kdf or aead", ErrInvalidEnvelope)
	}
	if env.Argon2.MemoryKiB < MinMemoryKiB || env.Argon2.MemoryKiB > MaxMemoryKiB ||
		env.Argon2.Iterations < MinIterations || env.Argon2.Iterations > MaxIterations ||
		env.Argon2.Parallelism < MinParallelism || env.Argon2.Parallelism > MaxParallelism {
		return nil, fmt.Errorf("%w: argon2 parameters out of safe bounds", ErrInvalidEnvelope)
	}
	salt, err := base64.RawURLEncoding.DecodeString(env.Argon2.SaltB64)
	if err != nil || len(salt) < MinSaltLen || len(salt) > MaxSaltLen {
		return nil, fmt.Errorf("%w: invalid salt", ErrInvalidEnvelope)
	}
	nonce, err := base64.RawURLEncoding.DecodeString(env.NonceB64)
	if err != nil || len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, fmt.Errorf("%w: invalid nonce", ErrInvalidEnvelope)
	}
	ciphertext, err := base64.RawURLEncoding.DecodeString(env.CiphertextB64)
	if err != nil || len(ciphertext) < 16 {
		return nil, fmt.Errorf("%w: invalid ciphertext", ErrInvalidEnvelope)
	}

	key := argon2.IDKey([]byte(password), salt, env.Argon2.Iterations, env.Argon2.MemoryKiB, env.Argon2.Parallelism, chacha20poly1305.KeySize)
	defer zeroBytes(key)

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, buildAAD(&env))
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	defer zeroBytes(plaintext)

	var profile CanonicalProfile
	if err := json.Unmarshal(plaintext, &profile); err != nil {
		return nil, fmt.Errorf("%w: invalid plaintext profile JSON", ErrInvalidProfile)
	}
	if err := ValidateProfile(&profile); err != nil {
		return nil, err
	}
	computedFP, err := ComputeFingerprint(profile)
	if err != nil {
		return nil, err
	}
	if profile.Metadata.FingerprintSHA256 != "" && profile.Metadata.FingerprintSHA256 != computedFP {
		return nil, ErrFingerprintMismatch
	}
	profile.Metadata.FingerprintSHA256 = computedFP
	return &profile, nil
}
