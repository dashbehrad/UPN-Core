package mobile

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/upn-network/upn/core/go/internal/desync"
	"github.com/upn-network/upn/core/go/internal/desynctun"
	"github.com/upn-network/upn/core/go/internal/transportiface"
)

// This file is the gomobile-bound entry point of the UPN 2.0 "Desync"
// connection mode for the Android app. It is the Desync counterpart of
// Connect/Session in session.go: the Android VpnService owns the TUN file
// descriptor, the app calls ConnectDesync, pumps TUN -> SendTun and
// TunSink.OnTunPacket -> TUN, and Close tears the session down.
//
// The transport here is not WebRTC: the user-space TCP/IP stack of
// internal/desynctun terminates every TCP connection and UDP flow in Go and
// dials the original destinations itself. TCP connections go through
// desync.Dialer, so the first TLS ClientHello of each connection is sent with
// the configured DPI-bypass strategy; every socket (TCP and UDP) is created
// with VpnService.protect(fd) through Protector so it leaves the device
// outside the VPN interface.

// desyncStage is the stage reported with StateDataPlaneOperational when a
// Desync session is up. Unlike the WebRTC stages it names the mode directly,
// so the app can tell a Desync session from a WebRTC one.
const desyncStage = "desync"

// desyncTunQueueSize is the number of TUN -> stack packets the device queues
// before dropping new ones (the same depth as the stack's channel endpoint).
const desyncTunQueueSize = 256

// desyncDialTimeout bounds one upstream TCP or UDP dial made by the stack, and
// desyncKeepAlive is the TCP keep-alive interval of those dials.
const (
	desyncDialTimeout = 10 * time.Second
	desyncKeepAlive   = 30 * time.Second
)

var (
	// errDesyncClosed is returned by SendTun after Close.
	errDesyncClosed = errors.New("mobile: desync session closed")
	// errDesyncProtect is returned when VpnService.protect rejects a socket.
	errDesyncProtect = errors.New("VpnService.protect rejected the socket")
	// errNoDesyncConfig is returned by ConnectDesync without a Config.
	errNoDesyncConfig = errors.New("desync: no config")
	// errNoDesyncProtector is returned by ConnectDesync when Config.Protector
	// is nil: without VpnService.protect the Desync sockets would be routed
	// back into the VPN interface and loop.
	errNoDesyncProtector = errors.New("desync: Config.Protector is required so the Desync sockets bypass the VPN interface")
)

// desyncTunDevice is the desynctun.Device of a mobile Desync session: it
// bridges the stack and the Android VpnService through the app's TunSink and
// SendTun.
//
// stack -> TUN: Write hands every IPv4 packet to TunSink.OnTunPacket (when a
// sink is set); the slice is copied because the stack reuses its buffer as
// soon as Write returns.
//
// TUN -> stack: SendTun queues IPv4 packets that Read returns to the stack's
// read pump. The queue is bounded: when it is full new packets are dropped
// (the stack drops excess packets the same way) and SendTun still returns
// nil, so a slow reader never blocks the app's TUN thread.
type desyncTunDevice struct {
	mtu   int
	sink  TunSink
	queue chan []byte
	done  chan struct{}

	closeOnce sync.Once
	closed    atomic.Bool
}

func newDesyncTunDevice(sink TunSink, mtu int) *desyncTunDevice {
	return &desyncTunDevice{
		mtu:   mtu,
		sink:  sink,
		queue: make(chan []byte, desyncTunQueueSize),
		done:  make(chan struct{}),
	}
}

// Name returns the adapter name reported to the stack.
func (d *desyncTunDevice) Name() string { return "tun0" }

// Read returns the next queued packet, or io.EOF after Close. It blocks until
// a packet arrives or the device is closed, which is what unblocks the
// stack's read pump on Close.
func (d *desyncTunDevice) Read(p []byte) (int, error) {
	for {
		select {
		case <-d.done:
			return 0, io.EOF
		default:
		}
		select {
		case <-d.done:
			return 0, io.EOF
		case pkt := <-d.queue:
			if len(pkt) > len(p) {
				// Does not fit the reader's buffer: drop it.
				continue
			}
			return copy(p, pkt), nil
		}
	}
}

// Write delivers one packet from the stack to the app's TunSink. Non-IPv4
// packets and packets larger than the MTU are dropped. It returns net.ErrClosed
// after Close, which stops the stack's write pump.
func (d *desyncTunDevice) Write(p []byte) (int, error) {
	if d.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	if !usableIPv4(p, d.mtu) {
		return len(p), nil
	}
	if d.sink != nil {
		cp := make([]byte, len(p))
		copy(cp, p)
		if d.closed.Load() {
			return 0, net.ErrClosed
		}
		d.sink.OnTunPacket(cp)
	}
	return len(p), nil
}

// Close closes the device: Read and Write return, and SendTun fails. It is
// safe to call more than once.
func (d *desyncTunDevice) Close() error {
	d.closeOnce.Do(func() {
		d.closed.Store(true)
		close(d.done)
	})
	return nil
}

// SendTun queues one IPv4 packet from the TUN adapter for the stack. It
// returns errDesyncClosed after Close and drops the packet (nil) when the
// queue is full.
func (d *desyncTunDevice) SendTun(pkt []byte) error {
	if d.closed.Load() {
		return errDesyncClosed
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case d.queue <- cp:
	default:
	}
	return nil
}

// protectedDialer returns a net.Dialer whose sockets are protected with
// VpnService.protect(fd) right after creation and before any traffic. Every
// TCP and UDP socket of the Desync stack goes through it, so the outer
// connections bypass the VPN interface.
func protectedDialer(p Protector, timeout, keepAlive time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout, KeepAlive: keepAlive}
	d.Control = func(network, address string, c syscall.RawConn) error {
		var protectErr error
		if err := c.Control(func(fd uintptr) {
			if !p.Protect(int(fd)) {
				protectErr = errDesyncProtect
			}
		}); err != nil {
			return err
		}
		return protectErr
	}
	return d
}

// parseDesyncConfig turns the settings JSON passed by the app into a
// validated desync.Config. An empty string means the Android defaults
// (desync.DefaultConfigForGOOS("android")); missing fields take their
// defaults, values are trimmed and normalized, and invalid values are
// rejected.
func parseDesyncConfig(configJSON string) (desync.Config, error) {
	trimmed := strings.TrimSpace(configJSON)
	if trimmed == "" {
		return desync.DefaultConfigForGOOS("android"), nil
	}
	var cfg desync.Config
	if err := json.Unmarshal([]byte(trimmed), &cfg); err != nil {
		return desync.Config{}, fmt.Errorf("desync: config JSON: %w", err)
	}
	cfg = cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return desync.Config{}, err
	}
	return cfg, nil
}

// DefaultDesyncConfigJSON returns the default Desync settings of the Android
// app as normalized JSON ({"mode":"auto","split_mode":"sni",
// "fake_sni":"www.google.com","ttl":3,"dns":"1.1.1.1"}).
func DefaultDesyncConfigJSON() string {
	b, err := json.Marshal(desync.DefaultConfigForGOOS("android"))
	if err != nil {
		return "{}"
	}
	return string(b)
}

// NormalizeDesyncConfigJSON validates settings JSON from the app and returns
// it with every missing field filled in and every value normalized. An empty
// string returns the default settings. Invalid settings are rejected with an
// error naming the offending field.
func NormalizeDesyncConfigJSON(configJSON string) (string, error) {
	cfg, err := parseDesyncConfig(configJSON)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return "", fmt.Errorf("desync: config JSON: %w", err)
	}
	return string(b), nil
}

// DesyncSession is a live Desync session: the user-space TCP/IP stack of
// internal/desynctun running over the protected Desync dialer. The app feeds
// it the packets read from the TUN file descriptor with SendTun and writes the
// packets delivered to Config.TunSink to that descriptor.
type DesyncSession struct {
	runner *desynctun.Runner
	dev    *desyncTunDevice
	cfg    desync.Config
	mtu    int
	events Events

	closeOnce sync.Once
	closed    atomic.Bool
	closeErr  error
}

// ConnectDesync starts a Desync session with the app's settings JSON and
// returns the live session. configJSON is the same JSON the desktop core
// stores for Desync (mode, split_mode, fake_sni, ttl, dns); empty means the
// Android defaults. cfgIn supplies Protector (required: every TCP and UDP
// socket of the stack is created with VpnService.protect(fd)), Events and
// TunSink, and the tunnel MTU (Config.MTU, clamped to 1100..1500, default
// 1280).
//
// Progress is reported through Config.Events: StateDataPlaneOperational with
// stage "desync" once the stack is running, StateError with stage
// StageConnectFailed on failure. Unlike the WebRTC session there is no
// handshake, no probe and no reconnect loop: Desync is a local user-space
// stack over plain TCP/UDP sockets, so the session is operational as soon as
// the stack is up and stays up until Close.
func ConnectDesync(cfgIn *Config, configJSON string) (*DesyncSession, error) {
	if cfgIn == nil {
		return nil, errNoDesyncConfig
	}
	cfg := *cfgIn
	emit := func(state, stage, detail string) {
		if cfg.Events != nil {
			cfg.Events.OnState(state, stage, detail)
		}
	}
	if cfg.Protector == nil {
		emit(StateError, StageConnectFailed, errNoDesyncProtector.Error())
		return nil, errNoDesyncProtector
	}
	dcfg, err := parseDesyncConfig(configJSON)
	if err != nil {
		emit(StateError, StageConnectFailed, err.Error())
		return nil, err
	}
	mtu := clampMTU(cfg.MTU)
	dev := newDesyncTunDevice(cfg.TunSink, mtu)
	tcpDialer := protectedDialer(cfg.Protector, desyncDialTimeout, desyncKeepAlive)
	udpDialer := protectedDialer(cfg.Protector, desyncDialTimeout, 0)
	runner, err := desynctun.Start(desynctun.Options{
		Device: dev,
		MTU:    mtu,
		Config: dcfg,
		Dial:   (&desync.Dialer{Config: dcfg, Dialer: tcpDialer}).DialContext,
		DialUDP: func(ctx context.Context, address string) (net.Conn, error) {
			return udpDialer.DialContext(ctx, "udp", address)
		},
		Logger: log.Printf,
	})
	if err != nil {
		_ = dev.Close()
		emit(StateError, StageConnectFailed, err.Error())
		return nil, err
	}
	s := &DesyncSession{
		runner: runner,
		dev:    dev,
		cfg:    dcfg,
		mtu:    mtu,
		events: cfg.Events,
	}
	emit(StateDataPlaneOperational, desyncStage, fmt.Sprintf("desync mode=%s split_mode=%s fake_sni=%s ttl=%d dns=%s mtu=%d",
		dcfg.Mode, dcfg.SplitMode, dcfg.FakeSNI, dcfg.TTL, dcfg.DNS, mtu))
	return s, nil
}

// SendTun hands one IPv4 packet read from the TUN file descriptor to the
// stack. Non-IPv4 packets and packets larger than the MTU are dropped and
// return nil (same contract as Session.SendTun); a packet that arrives while
// the internal queue is full is dropped as well. After Close it returns an
// error.
func (s *DesyncSession) SendTun(packet []byte) error {
	if s == nil {
		return errDesyncClosed
	}
	if s.closed.Load() {
		return errDesyncClosed
	}
	if !usableIPv4(packet, s.mtu) {
		return nil
	}
	return s.dev.SendTun(packet)
}

// desyncInfo is the JSON returned by DesyncSession.Info.
type desyncInfo struct {
	State       string `json:"state"`
	Mode        string `json:"mode"`
	SplitMode   string `json:"split_mode"`
	FakeSNI     string `json:"fake_sni"`
	TTL         int    `json:"ttl"`
	DNS         string `json:"dns"`
	MTU         int    `json:"mtu"`
	ActiveConns int    `json:"active_conns"`
	RxBytes     uint64 `json:"rx_bytes"`
	TxBytes     uint64 `json:"tx_bytes"`
	DroppedQUIC uint64 `json:"dropped_quic"`
}

// Info returns the session state and counters as JSON:
// {"state":"desync","mode","split_mode","fake_sni","ttl","dns","mtu",
// "active_conns","rx_bytes","tx_bytes","dropped_quic"}. active_conns counts
// the open TCP connections and UDP flows, rx_bytes/tx_bytes the payload
// relayed downstream/upstream and dropped_quic the QUIC flows dropped so
// browsers fall back to TCP/TLS.
func (s *DesyncSession) Info() string {
	if s == nil {
		return "{}"
	}
	st := s.runner.Stats()
	b, err := json.Marshal(desyncInfo{
		State:       "desync",
		Mode:        string(s.cfg.Mode),
		SplitMode:   s.cfg.SplitMode,
		FakeSNI:     s.cfg.FakeSNI,
		TTL:         int(s.cfg.TTL),
		DNS:         s.cfg.DNS,
		MTU:         s.mtu,
		ActiveConns: st.ActiveConns,
		RxBytes:     st.RxBytes,
		TxBytes:     st.TxBytes,
		DroppedQUIC: st.DroppedQUIC,
	})
	if err != nil {
		return "{}"
	}
	return string(b)
}

// Config returns the normalized Desync settings of the session as JSON.
func (s *DesyncSession) Config() string {
	if s == nil {
		return "{}"
	}
	b, err := json.Marshal(s.cfg)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// Close tears the session down: the stack stops, every open TCP connection
// and UDP flow is closed and the device is closed, so SendTun fails from then
// on. It emits StateDisconnected with stage "disconnected" once. It is safe
// to call more than once and does not hang when a peer stopped answering.
func (s *DesyncSession) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.closeErr = s.runner.Close()
		if s.events != nil {
			s.events.OnState(StateDisconnected, transportiface.StageDisconnected, "closed")
		}
	})
	return s.closeErr
}

// testDesyncTLSConfig is a test hook: when non-nil it supplies the TLS client
// configuration of TestDesync. It is nil in production, where
// desync.TestTLS verifies the server certificate against the system roots
// with ServerName=host.
var testDesyncTLSConfig func(host string) *tls.Config

// desyncTestResult is the JSON returned by TestDesync.
type desyncTestResult struct {
	OK     bool   `json:"ok"`
	RTTMs  int    `json:"rtt_ms"`
	Detail string `json:"detail"`
}

// TestDesync is the backend of the "Test" button of the Android Desync
// settings: it opens a TCP connection with the Desync settings JSON and
// performs a real TLS handshake to host:port (desync.TestTLS), reporting the
// outcome as JSON {"ok":bool,"rtt_ms":int,"detail":string}. host, port and
// timeoutMs default to www.google.com, 443 and 5000 ms; timeoutMs is clamped
// to 1000..15000 ms. Every failure, including malformed settings, is reported
// as ok=false with a detail, never as a Go error. The test socket is a plain
// socket, not protected with Protector: call it before the VPN interface is
// up (or accept that it follows the VPN's routes while it is).
func TestDesync(configJSON string, host string, port int, timeoutMs int) string {
	res := desyncTestResult{}
	finish := func() string {
		b, err := json.Marshal(res)
		if err != nil {
			return `{"ok":false,"rtt_ms":0,"detail":"cannot encode result"}`
		}
		return string(b)
	}
	cfg, err := parseDesyncConfig(configJSON)
	if err != nil {
		res.Detail = err.Error()
		return finish()
	}
	host = strings.TrimSpace(host)
	if host == "" {
		host = "www.google.com"
	}
	if port == 0 {
		port = 443
	}
	if port < 1 || port > 65535 {
		res.Detail = fmt.Sprintf("invalid port %d", port)
		return finish()
	}
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	if timeoutMs < 1000 {
		timeoutMs = 1000
	}
	if timeoutMs > 15000 {
		timeoutMs = 15000
	}
	timeout := time.Duration(timeoutMs) * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	dialer := &desync.Dialer{
		Config: cfg,
		Dialer: &net.Dialer{Timeout: timeout, KeepAlive: desyncKeepAlive},
	}
	var tlsCfg *tls.Config
	if testDesyncTLSConfig != nil {
		tlsCfg = testDesyncTLSConfig(host)
	}
	// A hostname is resolved with the DNS server of the Desync settings; the
	// handshake still uses the hostname as ServerName.
	addr, err := desync.ResolveHost(ctx, cfg.DNS, host)
	if err != nil {
		res.Detail = err.Error()
		return finish()
	}
	target := net.JoinHostPort(addr.String(), strconv.Itoa(port))
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, target)
	}
	rtt, err := desync.TestTLSWithConfig(ctx, cfg, dial, host, port, tlsCfg)
	if err != nil {
		res.Detail = err.Error()
		return finish()
	}
	res.OK = true
	res.RTTMs = rtt
	res.Detail = "tls handshake ok"
	return finish()
}
