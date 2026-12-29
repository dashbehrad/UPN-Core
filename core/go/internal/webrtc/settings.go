package webrtc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/pion/ice/v4"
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
// overhead is ~1230 bytes. Setting this to the tunnel MTU (1100) made the ICE
// transport drop every full-size datagram with "mux: failed to read from
// packetio.Buffer short buffer" (measured: a 16 KiB echo message never
// arrived). 1500 is pion's own default.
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

// NewIdentity generates a self-signed ECDSA P-256 certificate suitable for
// DTLS-SRTP and returns it with its fingerprint.
func NewIdentity(commonName string) (*Identity, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("webrtc: generate key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, fmt.Errorf("webrtc: serial: %w", err)
	}
	now := time.Now()
	tpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	cert, err := pion.NewCertificate(key, tpl)
	if err != nil {
		return nil, fmt.Errorf("webrtc: create certificate: %w", err)
	}
	fps, err := cert.GetFingerprints()
	if err != nil || len(fps) == 0 {
		return nil, fmt.Errorf("webrtc: certificate fingerprint: %w", err)
	}
	return &Identity{Cert: cert, Fingerprint: NormalizeFingerprint("sha-256 " + fps[0].Value)}, nil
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
}

func (c EngineConfig) mtu() int {
	if c.MTU <= 0 {
		return 1100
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
	if server {
		se.DisableCertificateFingerprintVerification(true)
		if err := se.SetAnsweringDTLSRole(pion.DTLSRoleServer); err != nil {
			// The only way this fails is an invalid role constant; both are valid.
			_ = err
		}
	}
	return se
}
