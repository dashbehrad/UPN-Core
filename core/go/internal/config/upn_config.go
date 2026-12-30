package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// URIPrefix is the retired upn://v1 profile prefix. It is kept only so the
	// v1 rejection path can name it; v1 profiles are no longer decrypted.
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

// CanonicalProfile is the in-memory form of a profile. Every supported profile
// is a upn://v2 profile: the WebRTC field carries its signed body and is never
// nil for a profile accepted by ValidateProfile.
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
	// ProfileFormat is 2 for profiles decoded from upn://v2. The v1 format was
	// removed in M8.
	ProfileFormat   uint32        `json:"profile_format,omitempty"`
	ProfileID       string        `json:"profile_id"`
	ProfileName     string        `json:"profile_name"`
	ProtocolVersion uint32        `json:"protocol_version"`
	RelayEndpoints  []string      `json:"relay_endpoints"`
	RoutingPolicy   RoutingPolicy `json:"routing_policy"`
	ServerEndpoints []string      `json:"server_endpoints"`
	VPNAddresses    VPNAddresses  `json:"vpn_addresses"`
	// WebRTC carries the upn://v2 profile body: WebRTC Direct endpoints, server
	// Ed25519 identity and signature. Every supported profile has it.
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

// CanonicalBytes produces the deterministic bytes a profile fingerprint is
// computed over. Since M8 every profile is a upn://v2 profile, whose identity
// is the signed payload itself (§3.1).
func CanonicalBytes(p CanonicalProfile) ([]byte, error) {
	payload, err := V2PayloadFromProfile(p)
	if err != nil {
		return nil, err
	}
	return V2SigningBytes(payload)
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
	// Only upn://v2 (WebRTC Direct) profiles exist since M8. A v1 profile has
	// no WebRTC endpoints, server identity or signature: reject it with the
	// migration message.
	if p.WebRTC == nil {
		return ErrLegacyProfile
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
	if p.ExpiresAt > 0 && p.ExpiresAt <= time.Now().Unix() {
		return fmt.Errorf("%w: profile expired", ErrInvalidProfile)
	}
	return validateWebRTCProfile(p)
}

// DecryptURI decodes a upn://v2 profile URI. A upn://v1 URI is rejected with
// ErrLegacyProfile, whose text tells the user to reissue the profile from the
// server.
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
	// upn://v1 profiles are no longer decrypted: the v1 format and its
	// transports (UPN1 over TLS/WebSocket) were removed in M8. Only a
	// upn://v2 profile from the server is accepted.
	return nil, ErrLegacyProfile
}
