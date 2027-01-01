package webrtc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pion/dtls/v3/pkg/protocol/handshake"
	"github.com/pion/ice/v4"
	"github.com/pion/transport/v5"
	pion "github.com/pion/webrtc/v4"
)

// Kernel UDP socket buffer sizes requested on both ends. The kernel caps them
// at net.core.rmem_max; a failed SetReadBuffer is not fatal. See listener.go
// and client.go for why they are set.
const (
	socketReadBuffer  = 4 << 20
	socketWriteBuffer = 1 << 20
)

// pionReceiveMTU is the size of the buffer pion's ICE transport reads UDP
// datagrams into. It is deliberately not the tunnel MTU: pion/webrtc v4.2.32
// hardcodes the SCTP outbound MTU at 1191 bytes (sctpOutboundMTU) and gives
// the caller no way to lower it, so a full-size SCTP packet plus DTLS record
// overhead is ~1230 bytes. Setting this to the tunnel MTU (1100 at the time)
// made the ICE transport drop every full-size datagram with "mux: failed to
// read from packetio.Buffer short buffer" (measured: a 16 KiB echo message
// never arrived). 1500 is pion's own default and also covers the default
// tunnel MTU of 1280: a 1280-byte tun message is larger than the 1191-byte
// SCTP outbound MTU, so pion splits it into two DATA chunks, each carried in
// its own SCTP packet well under 1500 bytes.
const pionReceiveMTU = 1500

// Timeouts are the ICE timeouts used on both ends. The plan's starting values
// are 10 s keepalive, 20-30 s disconnect.
type Timeouts struct {
	Keepalive    time.Duration
	Disconnected time.Duration
	Failed       time.Duration
}

// DefaultTimeouts returns the plan's starting ICE timeouts.
func DefaultTimeouts() Timeouts {
	return Timeouts{Keepalive: 10 * time.Second, Disconnected: 25 * time.Second, Failed: 30 * time.Second}
}

func (t Timeouts) withDefaults() Timeouts {
	d := DefaultTimeouts()
	if t.Keepalive == 0 {
		t.Keepalive = d.Keepalive
	}
	if t.Disconnected == 0 {
		t.Disconnected = d.Disconnected
	}
	if t.Failed == 0 {
		t.Failed = d.Failed
	}
	return t
}

// Identity is a DTLS certificate together with its sha-256 fingerprint. The
// server uses one persistent identity for all sessions; the client creates an
// ephemeral one per PeerConnection.
type Identity struct {
	Cert        *pion.Certificate
	Fingerprint string // normalized "sha-256 AA:BB:..."
}

// certFingerprint returns the normalized sha-256 fingerprint of a certificate.
// It is computed directly over the DER, so it always matches what
// "openssl x509 -fingerprint -sha256" prints and what DTLS puts in the SDP.
// (pion's Certificate.GetFingerprints is only usable on a certificate pion
// created itself: webrtc.NewCertificate re-signs its template, so passing a
// parsed certificate there yields a different certificate on every call.)
func certFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	var b strings.Builder
	b.WriteString("sha-256 ")
	for i, v := range sum {
		if i > 0 {
			b.WriteByte(':')
		}
		fmt.Fprintf(&b, "%02X", v)
	}
	return b.String()
}

// newSelfSignedIdentity builds a self-signed ECDSA P-256 certificate for DTLS
// and wraps it for pion without re-signing it, so the fingerprint reported in
// Identity always belongs to the PEM bytes returned alongside.
func newSelfSignedIdentity(commonName string, validFor time.Duration) (ident *Identity, certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("webrtc: generate key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("webrtc: serial: %w", err)
	}
	now := time.Now()
	tpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(validFor),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("webrtc: create certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("webrtc: parse certificate: %w", err)
	}
	pc := pion.CertificateFromX509(key, cert)
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("webrtc: marshal key: %w", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return &Identity{Cert: &pc, Fingerprint: certFingerprint(cert)}, certPEM, keyPEM, nil
}

// NewIdentity generates a self-signed ECDSA P-256 certificate suitable for
// DTLS-SRTP and returns it with its fingerprint.
func NewIdentity(commonName string) (*Identity, error) {
	ident, _, _, err := newSelfSignedIdentity(commonName, 365*24*time.Hour)
	if err != nil {
		return nil, err
	}
	return ident, nil
}

// LoadOrCreateIdentity returns the persistent server DTLS identity stored at
// certPath/keyPath, creating and saving a new one on first use. The client
// pins the fingerprint (the profile's dtls_fingerprint), so the server must
// keep the same certificate across restarts.
func LoadOrCreateIdentity(certPath, keyPath, commonName string) (*Identity, error) {
	if certPath == "" || keyPath == "" {
		return nil, fmt.Errorf("webrtc: identity paths are required")
	}
	if certPEM, err := os.ReadFile(certPath); err == nil {
		keyPEM, kerr := os.ReadFile(keyPath)
		if kerr != nil {
			return nil, fmt.Errorf("webrtc: read identity key %s: %w", keyPath, kerr)
		}
		ident, lerr := parseIdentity(certPEM, keyPEM)
		if lerr != nil {
			return nil, fmt.Errorf("webrtc: load identity %s: %w", certPath, lerr)
		}
		return ident, nil
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("webrtc: read identity cert %s: %w", certPath, err)
	}

	ident, certPEM, keyPEM, err := generateIdentity(commonName)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return nil, fmt.Errorf("webrtc: identity directory: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0o755); err != nil {
		return nil, fmt.Errorf("webrtc: identity directory: %w", err)
	}
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("webrtc: write identity key: %w", err)
	}
	if err := writeFileAtomic(certPath, certPEM, 0o644); err != nil {
		return nil, fmt.Errorf("webrtc: write identity cert: %w", err)
	}
	return ident, nil
}

func generateIdentity(commonName string) (ident *Identity, certPEM, keyPEM []byte, err error) {
	ident, certPEM, keyPEM, err = newSelfSignedIdentity(commonName, 10*365*24*time.Hour)
	return ident, certPEM, keyPEM, err
}

func parseIdentity(certPEM, keyPEM []byte) (*Identity, error) {
	cb, _ := pem.Decode(certPEM)
	if cb == nil || cb.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("no CERTIFICATE block")
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, fmt.Errorf("no private key block")
	}
	var key any
	var err error
	switch kb.Type {
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(kb.Bytes)
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(kb.Bytes)
	default:
		return nil, fmt.Errorf("unsupported key block %q", kb.Type)
	}
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	pc := pion.CertificateFromX509(key, cert)
	return &Identity{Cert: &pc, Fingerprint: certFingerprint(cert)}, nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// DefaultInterfaceFilter excludes tunnel interfaces from ICE candidate
// gathering so the transport never tries to send its own UDP traffic into the
// tunnel it carries.
func DefaultInterfaceFilter(name string) bool {
	lower := strings.ToLower(name)
	for _, prefix := range []string{"upn-srv0", "upn", "tun", "utun", "wintun", "wg", "tailscale"} {
		if strings.HasPrefix(lower, prefix) {
			return false
		}
	}
	return true
}

// EngineConfig carries the knobs shared by both ends of the spike.
type EngineConfig struct {
	MTU             int
	Timeouts        Timeouts
	IncludeLoopback bool // tests only
	InterfaceFilter func(string) bool
	UDPMux          ice.UDPMux // server only
	// Net, when non-nil, replaces the transport.Net pion uses for interface
	// enumeration (SettingEngine.SetNet). Android uses a FixedNet here
	// because netlink is restricted there (see fixednet.go).
	Net transport.Net
	// ClientHelloHook, when non-nil, replaces the DTLS ClientHello message
	// the client sends (SettingEngine.SetDTLSClientHelloMessageHook). The
	// covert-dtls ClientHello mimicry plugs in here (see mimicry_covert.go);
	// the server ignores it.
	ClientHelloHook func(handshake.MessageClientHello) handshake.Message
	// HandshakeMTU, when > 0, is the DTLS handshake MTU of this session
	// (SettingEngine.SetDTLSHandshakeMTU, a UPN patch on the local
	// pion/webrtc fork): handshake messages are fragmented into DTLS
	// records no larger than this, so each flight leaves as several small
	// datagrams. Zero keeps pion's default (1200). Smart TUN sets it on
	// both the client (from the user's Smart TUN settings) and the server
	// (from the server's WebRTC configuration).
	HandshakeMTU int
}

func (c EngineConfig) mtu() int {
	if c.MTU <= 0 {
		return DefaultProfileMTU
	}
	return c.MTU
}

func (c EngineConfig) filter() func(string) bool {
	if c.InterfaceFilter != nil {
		return c.InterfaceFilter
	}
	return DefaultInterfaceFilter
}

// newSettingEngine builds the pion SettingEngine for one session. server=true
// selects the answerer settings: the shared UDPMux, the DTLS server role, and
// disabled SDP fingerprint verification (compensated by AUTH, see VerifyAuth).
func newSettingEngine(ufrag, pwd string, cfg EngineConfig, server bool) pion.SettingEngine {
	var se pion.SettingEngine
	se.SetNetworkTypes([]pion.NetworkType{pion.NetworkTypeUDP4})
	se.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	se.SetICETCPMux(nil)
	se.DisableActiveTCP(true)
	se.SetICECredentials(ufrag, pwd)
	t := cfg.Timeouts.withDefaults()
	se.SetICETimeouts(t.Disconnected, t.Failed, t.Keepalive)
	se.SetIncludeLoopbackCandidate(cfg.IncludeLoopback)
	se.SetInterfaceFilter(cfg.filter())
	se.SetReceiveMTU(pionReceiveMTU)
	se.SetSCTPMaxMessageSize(16384)
	se.SetSCTPMaxReceiveBufferSize(4 << 20)
	if cfg.UDPMux != nil {
		se.SetICEUDPMux(cfg.UDPMux)
	}
	if cfg.Net != nil {
		se.SetNet(cfg.Net)
	}
	if !server && cfg.ClientHelloHook != nil {
		se.SetDTLSClientHelloMessageHook(cfg.ClientHelloHook)
	}
	if cfg.HandshakeMTU > 0 {
		se.SetDTLSHandshakeMTU(cfg.HandshakeMTU)
	}
	if server {
		se.DisableCertificateFingerprintVerification(true)
		if err := se.SetAnsweringDTLSRole(pion.DTLSRoleServer); err != nil {
			// The only way this fails is an invalid role constant; both are valid.
			_ = err
		}
	}
	return se
}
