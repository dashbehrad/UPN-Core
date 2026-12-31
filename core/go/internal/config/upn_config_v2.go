package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// The upn://v2 profile format (docs/WEBRTC_IMPLEMENTATION_PLAN.md §3.1): the
// same Argon2id + XChaCha20-Poly1305 envelope with a "upn-config-v2" AAD
// prefix and a payload that carries the WebRTC Direct endpoints (IPv4 literal,
// UDP port, DTLS certificate fingerprint), the server's Ed25519 identity and
// an Ed25519 signature over the canonical payload.
const (
	URIPrefixV2       = "upn://v2/"
	FormatVersionV2   = 2
	ProtocolVersionV2 = "2"

	// V2TransportDirect is the only transport a v2 server endpoint may name.
	V2TransportDirect = "webrtc-direct"

	// V2MinMTU and V2MaxMTU bound the tunnel MTU of a v2 profile (§6). 1280
	// (the IPv6 minimum link MTU) is the default the server issues; 1100 stays
	// the floor for servers and profiles configured before the default moved.
	// V2MaxMTU is 1500 (standard Ethernet): a larger MTU carries more payload
	// per WebRTC datagram on links that support it, while the 1280 default
	// stays safe on every path.
	V2MinMTU = 1100
	V2MaxMTU = 1500
	// V2DefaultMTU is the tunnel MTU used when a caller does not supply one.
	V2DefaultMTU = 1280
)

var (
	// ErrSignatureInvalid means the Ed25519 signature over the v2 payload does
	// not verify with the embedded server identity key.
	ErrSignatureInvalid = errors.New("configuration signature is invalid")
	// ErrReimportV2 is the message for a upn://v1 profile. The v1 profile
	// format and its transports (UPN1 over TLS/WebSocket) were removed in M8:
	// the only way forward is a new upn://v2 profile from the server.
	ErrReimportV2 = errors.New(LegacyProfileMessage)
	// ErrLegacyProfile is the same error under the name used by the v1
	// rejection points (DecryptURI, ValidateProfile, controller Connect).
	ErrLegacyProfile = ErrReimportV2
)

// LegacyProfileMessage is what a upn://v1 profile gets since M8.
const LegacyProfileMessage = "this profile is an old upn://v1 profile, which is no longer supported; reissue a upn://v2 profile from the server (run `upnd -add-client <name>` on the server) and import it again"

// WebRTCEndpoint is one server endpoint of a v2 profile.
type WebRTCEndpoint struct {
	Transport       string `json:"transport"` // "webrtc-direct"
	Address         string `json:"address"`   // IPv4 literal, no DNS
	Port            int    `json:"port"`
	DTLSFingerprint string `json:"dtls_fingerprint"` // "sha-256:AB:CD:..."
}

// V2ClientCredentials are the client credentials of a v2 profile. The
// public_key of v1 is dropped: the auth_token stays the shared secret from
// which the ICE credentials are derived.
type V2ClientCredentials struct {
	ClientID  string `json:"client_id"`
	AuthToken string `json:"auth_token"`
}

// V2ProfilePayload is the plaintext inside a upn://v2 envelope, in the field
// order used for canonical serialization and signing.
type V2ProfilePayload struct {
	ProtocolVersion       string              `json:"protocol_version"`
	ProfileID             string              `json:"profile_id"`
	ProfileName           string              `json:"profile_name"`
	IssuedAt              int64               `json:"issued_at"`
	ExpiresAt             int64               `json:"expires_at"`
	ServerEndpoints       []WebRTCEndpoint    `json:"server_endpoints"`
	ServerIdentityEd25519 string              `json:"server_identity_ed25519"`
	ClientCredentials     V2ClientCredentials `json:"client_credentials"`
	MTU                   uint16              `json:"mtu"`
	RoutingPolicy         RoutingPolicy       `json:"routing_policy"`
	DNSDefaults           DNSDefaults         `json:"dns_defaults"`
	VPNAddresses          VPNAddresses        `json:"vpn_addresses"`
	Signature             string              `json:"signature,omitempty"`
}

// WebRTCProfile is the v2-specific part of a stored CanonicalProfile: present
// (non-nil) only for profiles decoded from upn://v2.
type WebRTCProfile struct {
	Endpoints             []WebRTCEndpoint `json:"endpoints"`
	ServerIdentityEd25519 string           `json:"server_identity_ed25519"`
	Signature             string           `json:"signature,omitempty"`
}

// IsV2 reports whether the profile carries WebRTC endpoints (upn://v2).
func (p CanonicalProfile) IsV2() bool { return p.WebRTC != nil }

func ensureV2Slices(p *V2ProfilePayload) {
	if p.ServerEndpoints == nil {
		p.ServerEndpoints = []WebRTCEndpoint{}
	}
	if p.RoutingPolicy.IncludeCIDRs == nil {
		p.RoutingPolicy.IncludeCIDRs = []string{}
	}
	if p.RoutingPolicy.ExcludeCIDRs == nil {
		p.RoutingPolicy.ExcludeCIDRs = []string{}
	}
}

// V2SigningBytes returns the canonical bytes the Ed25519 signature covers: the
// compact JSON of the payload without its signature field.
func V2SigningBytes(p V2ProfilePayload) ([]byte, error) {
	ensureV2Slices(&p)
	p.Signature = ""
	return marshalCanonical(p)
}

// validDTLSFingerprint checks "sha-256:" followed by 32 colon-separated hex
// bytes (case-insensitive). The "sha-256 " form is accepted as well.
func validDTLSFingerprint(fp string) bool {
	s := strings.ToLower(strings.TrimSpace(fp))
	s = strings.TrimPrefix(s, "sha-256")
	s = strings.TrimPrefix(s, ":")
	s = strings.TrimPrefix(s, " ")
	parts := strings.Split(s, ":")
	if len(parts) != 32 {
		return false
	}
	for _, part := range parts {
		if len(part) != 2 {
			return false
		}
		if _, err := hex.DecodeString(part); err != nil {
			return false
		}
	}
	return true
}

func validateV2Payload(p *V2ProfilePayload, now time.Time) error {
	if p.ProtocolVersion != ProtocolVersionV2 {
		return fmt.Errorf("%w: protocol_version=%q (want %q)", ErrUnsupportedVersion, p.ProtocolVersion, ProtocolVersionV2)
	}
	if strings.TrimSpace(p.ProfileID) == "" || strings.TrimSpace(p.ProfileName) == "" {
		return fmt.Errorf("%w: missing profile_id or profile_name", ErrInvalidProfile)
	}
	if len(p.ServerEndpoints) == 0 {
		return fmt.Errorf("%w: at least one server_endpoint is required", ErrInvalidProfile)
	}
	for i, ep := range p.ServerEndpoints {
		if ep.Transport != V2TransportDirect {
			return fmt.Errorf("%w: server_endpoints[%d]: unsupported transport %q", ErrInvalidProfile, i, ep.Transport)
		}
		ip := net.ParseIP(ep.Address)
		if ip == nil || ip.To4() == nil || strings.Contains(ep.Address, ":") {
			return fmt.Errorf("%w: server_endpoints[%d]: address %q is not an IPv4 literal", ErrInvalidProfile, i, ep.Address)
		}
		if ep.Port < 1 || ep.Port > 65535 {
			return fmt.Errorf("%w: server_endpoints[%d]: port %d out of range", ErrInvalidProfile, i, ep.Port)
		}
		if !validDTLSFingerprint(ep.DTLSFingerprint) {
			return fmt.Errorf("%w: server_endpoints[%d]: dtls_fingerprint must be sha-256:AA:BB:... (32 bytes)", ErrInvalidProfile, i)
		}
	}
	pub, err := hex.DecodeString(strings.TrimSpace(p.ServerIdentityEd25519))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: server_identity_ed25519 must be hex of a 32-byte Ed25519 public key", ErrInvalidProfile)
	}
	if strings.TrimSpace(p.ClientCredentials.ClientID) == "" || strings.TrimSpace(p.ClientCredentials.AuthToken) == "" {
		return fmt.Errorf("%w: client_credentials need client_id and auth_token", ErrInvalidProfile)
	}
	if p.MTU < V2MinMTU || p.MTU > V2MaxMTU {
		return fmt.Errorf("%w: mtu %d out of range (%d..%d)", ErrInvalidProfile, p.MTU, V2MinMTU, V2MaxMTU)
	}
	if p.ExpiresAt > 0 && p.ExpiresAt <= now.Unix() {
		return fmt.Errorf("%w: profile expired", ErrInvalidProfile)
	}
	return nil
}

// SignV2Profile fills ServerIdentityEd25519 from the private key and sets the
// Ed25519 signature over V2SigningBytes.
func SignV2Profile(p *V2ProfilePayload, priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("config: invalid Ed25519 private key")
	}
	pub := priv.Public().(ed25519.PublicKey)
	p.ServerIdentityEd25519 = hex.EncodeToString(pub)
	if err := validateV2Payload(p, time.Now()); err != nil {
		return err
	}
	msg, err := V2SigningBytes(*p)
	if err != nil {
		return err
	}
	p.Signature = hex.EncodeToString(ed25519.Sign(priv, msg))
	return nil
}

// VerifyV2Signature checks the payload's Ed25519 signature against the
// embedded server_identity_ed25519 key.
func VerifyV2Signature(p V2ProfilePayload) error {
	pub, err := hex.DecodeString(strings.TrimSpace(p.ServerIdentityEd25519))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: bad server_identity_ed25519", ErrSignatureInvalid)
	}
	sig, err := hex.DecodeString(strings.TrimSpace(p.Signature))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: bad signature encoding", ErrSignatureInvalid)
	}
	msg, err := V2SigningBytes(p)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		return ErrSignatureInvalid
	}
	return nil
}

// ProfileFromV2 validates a v2 payload (structure, expiry, signature) and
// converts it to the CanonicalProfile the store and controller use.
func ProfileFromV2(p V2ProfilePayload) (*CanonicalProfile, error) {
	if err := validateV2Payload(&p, time.Now()); err != nil {
		return nil, err
	}
	if err := VerifyV2Signature(p); err != nil {
		return nil, err
	}
	endpoints := make([]string, 0, len(p.ServerEndpoints))
	for _, ep := range p.ServerEndpoints {
		endpoints = append(endpoints, net.JoinHostPort(ep.Address, fmt.Sprintf("%d", ep.Port)))
	}
	cp := &CanonicalProfile{
		AllowedTransports: []string{"webrtc"},
		ClientCredentials: ClientCredentials{
			ClientID:  p.ClientCredentials.ClientID,
			AuthToken: p.ClientCredentials.AuthToken,
		},
		DNSDefaults:     p.DNSDefaults,
		ExpiresAt:       p.ExpiresAt,
		IssuedAt:        p.IssuedAt,
		MTU:             p.MTU,
		ProfileFormat:   FormatVersionV2,
		ProfileID:       p.ProfileID,
		ProfileName:     p.ProfileName,
		ProtocolVersion: ProtocolVersion,
		RoutingPolicy:   p.RoutingPolicy,
		ServerEndpoints: endpoints,
		VPNAddresses:    p.VPNAddresses,
		WebRTC: &WebRTCProfile{
			Endpoints:             append([]WebRTCEndpoint(nil), p.ServerEndpoints...),
			ServerIdentityEd25519: strings.ToLower(strings.TrimSpace(p.ServerIdentityEd25519)),
			Signature:             strings.ToLower(strings.TrimSpace(p.Signature)),
		},
	}
	ensureNonNilSlices(cp)
	fp, err := ComputeFingerprint(*cp)
	if err != nil {
		return nil, err
	}
	cp.Metadata.FingerprintSHA256 = fp
	return cp, nil
}

// V2PayloadFromProfile rebuilds the signed v2 payload from a stored profile.
func V2PayloadFromProfile(p CanonicalProfile) (V2ProfilePayload, error) {
	if p.WebRTC == nil {
		return V2ProfilePayload{}, ErrReimportV2
	}
	payload := V2ProfilePayload{
		ProtocolVersion:       ProtocolVersionV2,
		ProfileID:             p.ProfileID,
		ProfileName:           p.ProfileName,
		IssuedAt:              p.IssuedAt,
		ExpiresAt:             p.ExpiresAt,
		ServerEndpoints:       append([]WebRTCEndpoint(nil), p.WebRTC.Endpoints...),
		ServerIdentityEd25519: p.WebRTC.ServerIdentityEd25519,
		ClientCredentials: V2ClientCredentials{
			ClientID:  p.ClientCredentials.ClientID,
			AuthToken: p.ClientCredentials.AuthToken,
		},
		MTU:           p.MTU,
		RoutingPolicy: p.RoutingPolicy,
		DNSDefaults:   p.DNSDefaults,
		VPNAddresses:  p.VPNAddresses,
		Signature:     p.WebRTC.Signature,
	}
	ensureV2Slices(&payload)
	return payload, nil
}

func validateWebRTCProfile(p *CanonicalProfile) error {
	payload, err := V2PayloadFromProfile(*p)
	if err != nil {
		return err
	}
	if err := validateV2Payload(&payload, time.Now()); err != nil {
		return err
	}
	return VerifyV2Signature(payload)
}

func buildAADV2(env *EncryptedEnvelope) []byte {
	s := fmt.Sprintf("upn-config-v2|%s|%d|%d|%d|%s|%s|%s",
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

// EncryptProfileV2 seals a signed v2 payload in a upn://v2 URI.
func EncryptProfileV2(p V2ProfilePayload, password string) (string, error) {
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
	return EncryptProfileV2WithParams(p, password, DefaultMemoryKiB, DefaultIterations, DefaultParallelism, salt, nonce)
}

// EncryptProfileV2WithParams allows deterministic test vectors.
func EncryptProfileV2WithParams(
	p V2ProfilePayload,
	password string,
	memoryKiB uint32,
	iterations uint32,
	parallelism uint8,
	salt []byte,
	nonce []byte,
) (string, error) {
	if err := validateV2Payload(&p, time.Now()); err != nil {
		return "", err
	}
	if err := VerifyV2Signature(p); err != nil {
		return "", err
	}
	ensureV2Slices(&p)
	plaintext, err := marshalCanonical(p)
	if err != nil {
		return "", err
	}
	defer zeroBytes(plaintext)

	env := EncryptedEnvelope{
		Version: FormatVersionV2,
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
	ciphertext := aead.Seal(nil, nonce, plaintext, buildAADV2(&env))
	env.CiphertextB64 = base64.RawURLEncoding.EncodeToString(ciphertext)
	envBytes, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	return URIPrefixV2 + base64.RawURLEncoding.EncodeToString(envBytes), nil
}

func decryptURIV2(uri, password string) (*CanonicalProfile, error) {
	rawB64 := strings.TrimPrefix(uri, URIPrefixV2)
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
	if env.Version != FormatVersionV2 {
		return nil, fmt.Errorf("%w: envelope version %d (want %d)", ErrUnsupportedVersion, env.Version, FormatVersionV2)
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
	plaintext, err := aead.Open(nil, nonce, ciphertext, buildAADV2(&env))
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	defer zeroBytes(plaintext)
	var payload V2ProfilePayload
	if err := json.Unmarshal(plaintext, &payload); err != nil {
		return nil, fmt.Errorf("%w: invalid plaintext v2 profile JSON", ErrInvalidProfile)
	}
	return ProfileFromV2(payload)
}

// V2FingerprintSHA256 returns the SHA-256 of the canonical signed payload
// (without signature) as hex.
func V2FingerprintSHA256(p V2ProfilePayload) (string, error) {
	b, err := V2SigningBytes(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}
