package transport

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	// ErrServerPinMissing means the profile carries no server key pin, so the
	// client cannot tell the real server from an impostor. Fail closed.
	ErrServerPinMissing = errors.New("profile has no server_pin: re-export it from the server (upn server add-client) and import it again")
	// ErrServerPinMismatch means the server presented a key other than the
	// pinned one: either a man-in-the-middle or the server was reinstalled.
	ErrServerPinMismatch = errors.New("server key pin mismatch")
)

// CertPin returns the base64 (standard, padded) SHA-256 digest of the DER
// SubjectPublicKeyInfo of cert. This is the value stored in profile.server_pin
// and in /etc/upn/certs/server.pin.
func CertPin(cert *x509.Certificate) (string, error) {
	if cert == nil {
		return "", errors.New("nil certificate")
	}
	spki, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(spki)
	return base64.StdEncoding.EncodeToString(sum[:]), nil
}

// pinnedTLSConfig returns a TLS client config that accepts exactly the server
// key identified by pin. Certificate chains are not used because UPN servers
// typically run a self-signed certificate issued for an IP address; identity is
// the public key itself, checked in constant time, plus the certificate
// validity window.
func pinnedTLSConfig(host, pin string) (*tls.Config, error) {
	pin = strings.TrimSpace(pin)
	if pin == "" {
		return nil, ErrServerPinMissing
	}
	want, err := base64.StdEncoding.DecodeString(pin)
	if err != nil || len(want) != sha256.Size {
		return nil, fmt.Errorf("%w: malformed server_pin", ErrServerPinMissing)
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: host,
		NextProtos: []string{"http/1.1"},
		// Chain verification is replaced by the exact public-key pin checked in
		// VerifyConnection below; this is a certificate pin, not "skip verify".
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("%w: server presented no certificate", ErrServerPinMismatch)
			}
			leaf := cs.PeerCertificates[0]
			now := time.Now()
			if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
				return fmt.Errorf("%w: server certificate is expired or not yet valid", ErrServerPinMismatch)
			}
			spki, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
			if err != nil {
				return fmt.Errorf("%w: unsupported server key: %v", ErrServerPinMismatch, err)
			}
			sum := sha256.Sum256(spki)
			if subtle.ConstantTimeCompare(sum[:], want) != 1 {
				return fmt.Errorf("%w: presented key does not match the pinned server key", ErrServerPinMismatch)
			}
			return nil
		},
	}
	return cfg, nil
}
