// Package mobile is the gomobile-bound entry point of the UPN core for the
// Android app (docs/WEBRTC_IMPLEMENTATION_PLAN.md §9.4).
//
// It has no Android build tag on purpose: the same code is unit-tested on the
// host against an in-process WebRTC listener, and `gomobile bind` compiles it
// for Android unchanged. Only gomobile-compatible types cross the boundary:
// strings, byte slices, ints, bools, errors, exported structs and exported
// interfaces (implemented on the Java side).
//
// The Android app supplies three callbacks:
//
//	Protector.Protect(fd)       wraps VpnService.protect(fd); it is called for
//	                            the transport's outer UDP socket right after it
//	                            is created, before any packet is sent.
//	Events.OnState(state, stage, detail)
//	                            connection progress; state is one of the
//	                            State* constants below, stage is the
//	                            transportiface stage (or a mobile-local failure
//	                            stage), detail is a human-readable message.
//	TunSink.OnTunPacket(packet) IPv4 packets arriving from the tunnel
//	                            (server -> TUN); the app writes them to the
//	                            TUN file descriptor.
//
// IPv4 only: SendTun drops anything that is not an IPv4 packet or that is
// larger than the tunnel MTU, and OnTunPacket is only called for IPv4 packets
// within the MTU. The profile's MTU is clamped to the plan's 1100..1500 range.
package mobile

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/upn-network/upn/core/go/internal/config"
)

// CoreVersion is the product version reported by Version. It matches upnd's
// CoreVersion and the product version (2.0).
const CoreVersion = "2.0"

// Version returns the core version.
func Version() string { return CoreVersion }

// State names passed to Events.OnState. The first four match the
// transportiface stage names; the rest are mobile-local.
const (
	StateEndpointReachable    = "endpoint_reachable"
	StateSessionEstablishing  = "session_establishing"
	StateAuthenticated        = "authenticated"
	StateDataPlaneOperational = "data_plane_operational"
	StateReconnecting         = "reconnecting"
	StateDisconnected         = "disconnected"
	StateError                = "error"
)

// Failure stages passed to Events.OnState together with StateError or
// StateReconnecting.
const (
	StageConnectFailed = "connect_failed"
	StageAuthFailed    = "auth_failed"
	StageProbeFailed   = "probe_failed"
	// StageProfileInvalid is the stage TestSmartTun reports when the stored
	// profile is missing, malformed or not a upn://v2 profile.
	StageProfileInvalid = "profile_invalid"
)

// Protector is implemented by the Android app. Protect must mark the socket
// with the given file descriptor so its traffic bypasses the VPN interface
// (VpnService.protect(fd)) and report whether that succeeded. It is called
// from Go for the transport's outer UDP socket before the first packet.
type Protector interface {
	Protect(fd int) bool
}

// Events receives connection progress. OnState is called from Go goroutines;
// the implementation must be safe to call from any thread and should not block.
type Events interface {
	OnState(state string, stage string, detail string)
}

// TunSink receives IPv4 packets from the tunnel (server -> TUN). The packet
// slice is only valid for the duration of the call; gomobile copies it into a
// Java byte[] anyway.
type TunSink interface {
	OnTunPacket(packet []byte)
}

// Config is what Connect needs from the platform.
type Config struct {
	// Protector protects the transport's outer socket (required on Android).
	Protector Protector
	// Events receives state changes (optional).
	Events Events
	// TunSink receives tunnel -> TUN packets (optional; the tun channel still
	// works for probes and streams without it).
	TunSink TunSink
	// LocalIP is the IPv4 address of the physical interface the outer UDP
	// socket must bind to ("" lets the OS choose). On Android this is the
	// active network's address from ConnectivityManager/LinkProperties.
	LocalIP string
	// InterfaceName, InterfaceIndex and InterfaceMTU describe that interface.
	// When set, pion is given this fixed interface list instead of enumerating
	// the OS interfaces, which Android 11+ denies to apps (netlink/SELinux).
	InterfaceName  string
	InterfaceIndex int
	InterfaceMTU   int
	// MTU overrides the profile's tunnel MTU when > 0 (still clamped to
	// 1100..1500).
	MTU int
	// MemoryPath is the endpoint memory file the session learns in (Android:
	// <filesDir>/endpoint-memory.json). Empty disables endpoint memory for
	// this session.
	MemoryPath string
	// NetworkKey names the active network for the endpoint memory (the Java
	// side builds it with NetworkKeys.of(iface, gateway, localIP), for
	// example "wlan0:192.168.1.1"). Empty derives it from InterfaceName and
	// LocalIP (netmemory.MobileKey).
	NetworkKey string
	// EndpointLock forces one server endpoint ("8443" or
	// "203.0.113.5:8443"). Empty or "auto"/"none" means automatic ordering.
	// An invalid value is logged and ignored.
	EndpointLock string
	// ClientHelloProfile selects the browser family of the mimicked DTLS
	// ClientHello: "auto" (default: Chrome or Firefox, random per session),
	// "chrome", "firefox" or "off" (plain pion hello). Empty means "auto".
	// An invalid value is logged and ignored.
	ClientHelloProfile string
	// SmartTunConfig is the Smart TUN settings JSON ({"strategy",
	// "handshake_mtu", "fake_ttl", "junk_count"}; see
	// DefaultSmartTunConfigJSON / NormalizeSmartTunConfigJSON). Non-empty
	// turns the session into Smart TUN: the same WebRTC TUN tunnel to the
	// profile's server, with the DTLS handshake fragmented/reshaped on the
	// outer UDP socket. Empty is plain TUN. An invalid value is logged and
	// the Android defaults are used.
	SmartTunConfig string

	// Test hooks (not visible to gomobile).
	includeLoopback bool
	timeouts        *Timeouts
	probeTimeout    int // milliseconds; 0 = 5000
	authTimeoutMs   int // 0 = default (15 s)
}

// Timeouts mirrors webrtc.Timeouts for tests (gomobile does not see this type
// because no exported API uses it).
type Timeouts struct {
	Keepalive    int // milliseconds
	Disconnected int
	Failed       int
}

// importSummary is the JSON ImportProfile returns.
type importSummary struct {
	ProfileID         string                  `json:"profile_id"`
	ProfileName       string                  `json:"profile_name"`
	MTU               int                     `json:"mtu"`
	FingerprintSHA256 string                  `json:"fingerprint_sha256"`
	ExpiresAt         int64                   `json:"expires_at"`
	VPNIPv4CIDR       string                  `json:"vpn_ipv4_cidr"`
	Endpoints         []config.WebRTCEndpoint `json:"endpoints"`
	// ProfileJSON is the canonical profile to persist in the app's profile
	// store and pass back to Connect.
	ProfileJSON string `json:"profile_json"`
}

// ImportProfile decrypts and verifies a upn://v2 profile URI and returns a
// JSON summary (importSummary) that includes the canonical profile JSON to
// store. A upn://v1 URI is rejected with the reissue message: the v1 profile
// format and its Java transport path were removed in M8.
func ImportProfile(uri string, password string) (string, error) {
	uri = strings.TrimSpace(uri)
	if uri == "" {
		return "", errors.New("paste your upn://v2/... configuration URI first")
	}
	if !strings.HasPrefix(uri, "upn://") {
		return "", errors.New("configuration must start with upn://")
	}
	if !strings.HasPrefix(uri, config.URIPrefixV2) {
		return "", config.ErrLegacyProfile
	}
	if password == "" {
		return "", errors.New("enter the export password you chose for this configuration")
	}
	p, err := config.DecryptURI(uri, password)
	if err != nil {
		return "", friendlyImportError(err)
	}
	if !p.IsV2() || p.WebRTC == nil {
		return "", errors.New("configuration is not a WebRTC profile")
	}
	if err := config.ValidateProfile(p); err != nil {
		return "", friendlyImportError(err)
	}
	profileJSON, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("could not encode profile: %w", err)
	}
	fp, err := config.V2PayloadFromProfile(*p)
	if err != nil {
		return "", err
	}
	fpHex, err := config.V2FingerprintSHA256(fp)
	if err != nil {
		return "", err
	}
	out := importSummary{
		ProfileID:         p.ProfileID,
		ProfileName:       p.ProfileName,
		MTU:               int(p.MTU),
		FingerprintSHA256: fpHex,
		ExpiresAt:         p.ExpiresAt,
		VPNIPv4CIDR:       p.VPNAddresses.IPv4CIDR,
		Endpoints:         append([]config.WebRTCEndpoint(nil), p.WebRTC.Endpoints...),
		ProfileJSON:       string(profileJSON),
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// friendlyImportError turns the config package's sentinel errors into messages
// the app can show directly.
func friendlyImportError(err error) error {
	switch {
	case errors.Is(err, config.ErrDecryptionFailed):
		return errors.New("could not decrypt configuration: check the password and try again")
	case errors.Is(err, config.ErrSignatureInvalid):
		return errors.New("configuration signature is invalid: the profile was modified or not issued by this server")
	case errors.Is(err, config.ErrUnsupportedVersion):
		return fmt.Errorf("unsupported configuration version: %v", err)
	default:
		return err
	}
}

// clampMTU bounds the tunnel MTU to the plan's 1100..1500 range (v2 profiles
// carry their own MTU inside that range; the clamp is defense in depth). A
// zero or unset value becomes the 1280 default.
func clampMTU(mtu int) int {
	if mtu <= 0 {
		return config.V2DefaultMTU
	}
	if mtu < config.V2MinMTU {
		return config.V2MinMTU
	}
	if mtu > config.V2MaxMTU {
		return config.V2MaxMTU
	}
	return mtu
}

// usableIPv4 reports whether pkt is an IPv4 packet that fits the tunnel MTU.
func usableIPv4(pkt []byte, mtu int) bool {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return false
	}
	if mtu > 0 && len(pkt) > mtu {
		return false
	}
	return true
}
