package webrtc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ProfileIdentity is the server's long-term Ed25519 identity. It signs every
// upn://v2 profile the server issues; clients pin the public half through
// server_identity_ed25519, so the key must persist across restarts and
// reinstalls that keep /etc/upn.
//
// Files: certs/identity_ed25519.key (PKCS#8 PEM, 0600) and
// certs/identity_ed25519.pub (SPKI PEM, 0644).
type ProfileIdentity struct {
	Private ed25519.PrivateKey
	Public  ed25519.PublicKey
	// PublicHex is the lowercase hex of the 32-byte public key, the form
	// V2ProfilePayload.ServerIdentityEd25519 carries.
	PublicHex string
}

func encodeProfileKeyPEM(priv ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func encodeProfilePubPEM(pub ed25519.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// LoadOrCreateProfileIdentity loads the Ed25519 profile signing identity from
// keyPath (and pubPath), creating a new one on first use. pubPath may be
// empty: it then defaults to keyPath with the extension replaced by ".pub".
func LoadOrCreateProfileIdentity(keyPath, pubPath string) (*ProfileIdentity, error) {
	if strings.TrimSpace(keyPath) == "" {
		return nil, fmt.Errorf("webrtc: profile identity key path is required")
	}
	if strings.TrimSpace(pubPath) == "" {
		pubPath = strings.TrimSuffix(keyPath, filepath.Ext(keyPath)) + ".pub"
	}
	if raw, err := os.ReadFile(keyPath); err == nil {
		block, _ := pem.Decode(raw)
		if block == nil {
			return nil, fmt.Errorf("webrtc: profile identity %s: no PEM block", keyPath)
		}
		keyAny, perr := x509.ParsePKCS8PrivateKey(block.Bytes)
		if perr != nil {
			return nil, fmt.Errorf("webrtc: profile identity %s: %w", keyPath, perr)
		}
		priv, ok := keyAny.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("webrtc: profile identity %s is not an Ed25519 key", keyPath)
		}
		pub := priv.Public().(ed25519.PublicKey)
		want, werr := encodeProfilePubPEM(pub)
		if werr != nil {
			return nil, werr
		}
		if cur, rerr := os.ReadFile(pubPath); rerr != nil || !bytes.Equal(cur, want) {
			if err := writeFileAtomic(pubPath, want, 0o644); err != nil {
				return nil, fmt.Errorf("webrtc: write profile public key %s: %w", pubPath, err)
			}
		}
		return &ProfileIdentity{Private: priv, Public: pub, PublicHex: hex.EncodeToString(pub)}, nil
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("webrtc: read profile identity %s: %w", keyPath, err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("webrtc: generate profile identity: %w", err)
	}
	keyPEM, err := encodeProfileKeyPEM(priv)
	if err != nil {
		return nil, err
	}
	pubPEM, err := encodeProfilePubPEM(pub)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return nil, fmt.Errorf("webrtc: profile identity directory: %w", err)
	}
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("webrtc: write profile identity key: %w", err)
	}
	if err := writeFileAtomic(pubPath, pubPEM, 0o644); err != nil {
		return nil, fmt.Errorf("webrtc: write profile public key: %w", err)
	}
	return &ProfileIdentity{Private: priv, Public: pub, PublicHex: hex.EncodeToString(pub)}, nil
}

// FingerprintV2 formats a normalized DTLS fingerprint ("sha-256 AA:BB:...")
// as the "sha-256:AA:BB:..." string that upn://v2 profiles carry.
func FingerprintV2(fp string) string {
	n := NormalizeFingerprint(fp)
	return "sha-256:" + strings.TrimPrefix(n, "sha-256 ")
}

// MTU bounds of the WebRTC data plane (docs/WEBRTC_IMPLEMENTATION_PLAN.md §9.2).
// 1280 is the IPv6 minimum link MTU and the default tunnel MTU; the server
// clamps its SCTP MSS to MTU-40 (1240 at 1280), so the server listener and the
// upn://v2 profile it issues must agree on a value inside these bounds. The
// 1100 floor stays for servers and profiles configured before the default
// moved from 1100 to 1280.
const (
	MinProfileMTU     = 1100
	DefaultProfileMTU = 1280
	MaxProfileMTU     = 1500
)

// ClampProfileMTU maps a configured MTU to the WebRTC data-plane range. A zero
// or unset value becomes DefaultProfileMTU (1280); values below the minimum are
// raised to MinProfileMTU and values above the maximum lowered to MaxProfileMTU.
func ClampProfileMTU(mtu int) int {
	if mtu <= 0 {
		return DefaultProfileMTU
	}
	if mtu < MinProfileMTU {
		return MinProfileMTU
	}
	if mtu > MaxProfileMTU {
		return MaxProfileMTU
	}
	return mtu
}
