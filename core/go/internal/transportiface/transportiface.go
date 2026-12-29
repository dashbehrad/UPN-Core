// Package transportiface is the boundary between the controller/local proxy
// and the tunnel transport. It has no dependency on pion (or on any other
// transport implementation) so a second transport can be added later without
// touching the controller or the local proxy (docs/WEBRTC_IMPLEMENTATION_PLAN.md
// §2.1).
//
// The only implementation today is the WebRTC Direct transport in
// internal/webrtc ("webrtc"). The legacy UPN1/TCP/WSS data plane stays in
// transport.LocalProxy until M8 and does not implement this interface.
package transportiface

import (
	"context"
	"io"
	"net"
	"time"
)

// TransportWebRTC is the Name of the WebRTC Direct transport.
const TransportWebRTC = "webrtc"

// Stage names reported through SessionConfig.OnStage and surfaced by the
// controller in StatusSnapshot.Stage / get_stats.
const (
	// StageEndpointReachable: the profile is valid and the client's UDP socket
	// is bound with the local session description installed. No packet from
	// the server has been seen yet.
	StageEndpointReachable = "endpoint_reachable"
	// StageSessionEstablishing: STUN/ICE and DTLS are in progress.
	StageSessionEstablishing = "session_establishing"
	// StageAuthenticated: AUTH_OK was received on the ctrl channel.
	StageAuthenticated = "authenticated"
	// StageDataPlaneOperational: a real in-tunnel probe completed.
	StageDataPlaneOperational = "data_plane_operational"
	// StageProbeFailed: the session authenticated but the in-tunnel probe got
	// no answer; the controller never reports DataPlaneOperational.
	StageProbeFailed = "probe_failed"
	// StageReconnecting: the session died and the controller is re-dialing.
	StageReconnecting = "reconnecting"
	// StageDisconnected: no session.
	StageDisconnected = "disconnected"
)

// Endpoint is one server endpoint from a upn://v2 profile: an IPv4 literal,
// a UDP port and the server's DTLS certificate fingerprint (the pin).
type Endpoint struct {
	Address     string `json:"address"`
	Port        int    `json:"port"`
	Fingerprint string `json:"dtls_fingerprint"`
}

// SessionConfig is what the controller hands to Transport.Connect.
type SessionConfig struct {
	// Endpoints are tried in order until one session comes up.
	Endpoints []Endpoint
	ClientID  string
	AuthToken string
	// Key is the credential key K derived from AuthToken (CredentialKey). When
	// nil the transport derives it from AuthToken.
	Key         []byte
	MTU         int
	ResumeToken string // previous session's resume token (network-change path)
	Slot        int    // credential slot 0..CredentialSlots-1
	AuthTimeout time.Duration
	// OnStage, when set, is called as the session progresses (Stage* values).
	OnStage func(stage string)
	// ProtectFD, when set, is called with the file descriptor of every outer
	// socket the transport opens, before the first packet is sent. On Android
	// it wraps VpnService.protect(fd) so the socket bypasses the tunnel; a
	// non-nil error aborts the connect.
	ProtectFD func(fd int) error
	// LocalInterface, when set, pins the transport to one physical interface
	// and address instead of enumerating the OS interface list. Android 11+
	// blocks netlink for apps, so the app supplies the active network's
	// interface (from ConnectivityManager) and the transport binds its outer
	// socket to that address and serves pion a fixed interface list.
	LocalInterface *LocalInterface
}

// LocalInterface is the physical interface a mobile client's outer socket must
// use (see SessionConfig.LocalInterface).
type LocalInterface struct {
	Name  string // e.g. "wlan0", "rmnet_data0"
	Index int    // interface index from the OS
	MTU   int
	IPv4  string // dotted-quad local address of that interface
}

// Transport establishes tunnel sessions. Name is "webrtc" today.
type Transport interface {
	Name() string
	// Connect establishes a session and returns once the ctrl channel is
	// authenticated and the tun channel is open. It is cancellable through ctx.
	Connect(ctx context.Context, cfg SessionConfig) (Session, error)
}

// PacketChannel is the unreliable, unordered tun packet channel (client side).
// Send drops the packet when the channel is above its backpressure high-water
// mark and returns ErrBackpressure-style errors; OnPacket replaces the single
// receive callback.
type PacketChannel interface {
	Send(pkt []byte) error
	OnPacket(fn func(pkt []byte))
}

// Stream is one reliable, ordered s-N stream to a target ("host:port"). It
// behaves like a TCP connection: CloseWrite half-closes the write side (the
// target sees EOF and its remaining bytes still arrive), Reset aborts both
// directions.
type Stream interface {
	io.ReadWriteCloser
	CloseWrite() error
	Reset() error
}

// ProbeResult is the outcome of a successful in-tunnel probe.
type ProbeResult struct {
	Target   string  `json:"target"`
	RTTMs    float64 `json:"rtt_ms"`
	Attempts int     `json:"attempts"`
	Bytes    int     `json:"bytes"`
}

// SessionInfo is the non-secret identity of an authenticated session.
type SessionInfo struct {
	SessionID string `json:"session_id"`
	// Endpoint is the server endpoint this session is attached to
	// ("addr:port"), for display and exit-node reporting.
	Endpoint string `json:"endpoint,omitempty"`
	VPNIP    string `json:"vpn_ip"`
	MTU      int    `json:"mtu"`
	DNS      string `json:"dns"`
	// Gateway is the tunnel gateway derived from VPNIP (x.y.z.1); the probe
	// target.
	Gateway string `json:"gateway"`
	// ResumeToken is the session token for IP resume. Never serialized.
	ResumeToken string `json:"-"`
	// Slot is the credential slot (0..CredentialSlots-1) this session used.
	// Transport.Connect picks the slot per endpoint attempt when it races
	// several endpoints, so the controller reads it back to resume on a
	// different slot next time.
	Slot int `json:"slot,omitempty"`
}

// Session is one authenticated tunnel session.
type Session interface {
	// Tun returns the packet channel (unreliable/unordered).
	Tun() PacketChannel
	// OpenStream opens one reliable ordered stream to target ("host:port").
	OpenStream(ctx context.Context, target string) (Stream, error)
	// Resolve sends a DNS query over the dns channel and returns the A/AAAA
	// addresses of the answer.
	Resolve(ctx context.Context, name string, qtype uint16) ([]net.IP, error)
	// Probe sends a real packet through the data plane (ICMP echo to the
	// tunnel gateway over the tun channel) and returns once an answer comes
	// back. The controller sets DataPlaneOperational only after this succeeds.
	Probe(ctx context.Context) (ProbeResult, error)
	// Ping measures a ctrl-channel round trip (app-level keepalive).
	Ping(ctx context.Context) (time.Duration, error)
	// Info returns the session identity.
	Info() SessionInfo
	// Stats returns the client-side per-hop counters.
	Stats() Stats
	// Done is closed when the session dies (peer connection failed/closed,
	// channels closed by the server, or Close called).
	Done() <-chan struct{}
	// Close tears the session down.
	Close() error
}

// Stats are the client-side per-hop counters (audit §10 counter table) plus
// the probe/ping counters added in M3. All fields are cumulative for the
// session.
type Stats struct {
	Transport    string `json:"transport"`
	SessionID    string `json:"session_id,omitempty"`
	VPNIP        string `json:"vpn_ip,omitempty"`
	SessionAgeMs int64  `json:"session_age_ms"`
	Reconnects   uint64 `json:"reconnects,omitempty"`

	// tun channel (client -> server via Send, server -> client via OnPacket)
	TunTxFrames  uint64 `json:"tun_tx_frames"`
	TunTxBytes   uint64 `json:"tun_tx_bytes"`
	TunTxDropped uint64 `json:"tun_tx_dropped"`
	TunRxFrames  uint64 `json:"tun_rx_frames"`
	TunRxBytes   uint64 `json:"tun_rx_bytes"`

	// s-N streams
	StreamsOpened   uint64 `json:"streams_opened"`
	StreamsFailed   uint64 `json:"streams_failed"`
	StreamBytesUp   uint64 `json:"stream_bytes_up"`
	StreamBytesDown uint64 `json:"stream_bytes_down"`

	// dns channel
	DNSQueries  uint64 `json:"dns_queries"`
	DNSFailures uint64 `json:"dns_failures"`

	// probes (in-tunnel ICMP echo) and ctrl ping
	ProbesSent     uint64  `json:"probes_sent"`
	ProbesOK       uint64  `json:"probes_ok"`
	ProbesFailed   uint64  `json:"probes_failed"`
	CtrlPings      uint64  `json:"ctrl_pings"`
	CtrlPongs      uint64  `json:"ctrl_pongs"`
	LastCtrlRTTMs  float64 `json:"last_ctrl_rtt_ms,omitempty"`
	LastProbeRTTMs float64 `json:"last_probe_rtt_ms,omitempty"`
}
