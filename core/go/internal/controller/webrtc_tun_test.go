package controller

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/transportiface"
	"github.com/upn-network/upn/core/go/internal/webrtc"
	"github.com/upn-network/upn/core/go/tunnel"
)

// fakeTunDevice is an in-memory tunnel.Device: the test plays the OS by
// pushing packets into readCh (as if the kernel routed them to the adapter)
// and reading what the controller wrote back from writeCh.
type fakeTunDevice struct {
	name string

	mu        sync.Mutex
	closed    bool
	cidrs     []string
	reconfErr error
	closes    int
	readCh    chan []byte
	writeCh   chan []byte
	closedCh  chan struct{}
	refreshed [][]string
}

func newFakeTunDevice(name string) *fakeTunDevice {
	return &fakeTunDevice{
		name:     name,
		readCh:   make(chan []byte, 64),
		writeCh:  make(chan []byte, 256),
		closedCh: make(chan struct{}),
	}
}

func (f *fakeTunDevice) Name() string { return f.name }

func (f *fakeTunDevice) Read(p []byte) (int, error) {
	select {
	case pkt := <-f.readCh:
		return copy(p, pkt), nil
	case <-f.closedCh:
		return 0, io.EOF
	}
}

func (f *fakeTunDevice) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, errors.New("fake tun closed")
	}
	cp := append([]byte(nil), p...)
	select {
	case f.writeCh <- cp:
	default:
	}
	return len(p), nil
}

func (f *fakeTunDevice) Reconfigure(cidr string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.reconfErr != nil {
		return f.reconfErr
	}
	if f.closed {
		return errors.New("fake tun closed")
	}
	f.cidrs = append(f.cidrs, cidr)
	return nil
}

func (f *fakeTunDevice) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.closed = true
		f.closes++
		close(f.closedCh)
	}
	return nil
}

// inject simulates the kernel handing a packet to the TUN adapter.
func (f *fakeTunDevice) inject(pkt []byte) {
	cp := append([]byte(nil), pkt...)
	f.readCh <- cp
}

func (f *fakeTunDevice) isClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

// RefreshBypass implements tunnel.BypassRefresher so the reconnect tests can
// see the controller move the server endpoint routes before each dial (M16).
func (f *fakeTunDevice) RefreshBypass(ips []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refreshed = append(f.refreshed, append([]string(nil), ips...))
	return nil
}

func (f *fakeTunDevice) refreshCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.refreshed)
}

func (f *fakeTunDevice) refreshedIPs() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]string(nil), f.refreshed...)
}

func (f *fakeTunDevice) reconfigured() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.cidrs...)
}

// icmpEchoToGateway builds an IPv4 ICMP echo request from src to dst.
func icmpEchoToGateway(src, dst string, id, seq uint16) []byte {
	icmp := make([]byte, 8+16)
	icmp[0] = 8 // echo request
	for i := 8; i < len(icmp); i++ {
		icmp[i] = byte(i)
	}
	binary.BigEndian.PutUint16(icmp[4:6], id)
	binary.BigEndian.PutUint16(icmp[6:8], seq)
	binary.BigEndian.PutUint16(icmp[2:4], ipChecksum(icmp))
	pkt := make([]byte, 20+len(icmp))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	binary.BigEndian.PutUint16(pkt[4:6], 0x4321)
	pkt[8] = 64
	pkt[9] = 1 // ICMP
	copy(pkt[12:16], net.ParseIP(src).To4())
	copy(pkt[16:20], net.ParseIP(dst).To4())
	binary.BigEndian.PutUint16(pkt[10:12], ipChecksum(pkt[:20]))
	copy(pkt[20:], icmp)
	return pkt
}

// setupTUNController wires a controller in TUN mode to the in-process WebRTC
// listener with a fake TUN device installed through the tunnel manager.
func setupTUNController(t *testing.T, dp *pongDataPlane) (*Controller, *webrtc.Listener, *fakeTunDevice, *tunnel.Config) {
	t.Helper()
	l := startWebRTCListener(t, dp)
	c, _ := newWebRTCController(t, l)
	dev := newFakeTunDevice("faketun0")
	got := &tunnel.Config{}
	c.TUN().SetFactory(func(cfg tunnel.Config) (tunnel.Device, error) {
		*got = cfg
		return dev, nil
	})
	if err := c.SetMode(ModeTUN); err != nil {
		t.Fatalf("SetMode(TUN): %v", err)
	}
	return c, l, dev, got
}

// TestTUNModeDataPlaneThroughTunChannel: TUN mode reaches DataPlaneOperational
// with active_transport "webrtc_tun" and no LocalProxy, configures the adapter
// from the lease, and carries a real packet both ways: a packet written to the
// adapter goes over the tun channel to the server data plane and the answer is
// written back to the adapter.
func TestTUNModeDataPlaneThroughTunChannel(t *testing.T) {
	dp := newPongDataPlane(true)
	c, _, dev, cfg := setupTUNController(t, dp)
	rec := recordStates(c)

	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	st := waitStateWithin(t, c, StateDataPlaneOperational, 15*time.Second)
	if st.ActiveTransport != "webrtc_tun" {
		t.Fatalf("active_transport = %q, want webrtc_tun", st.ActiveTransport)
	}
	if st.LocalProxyAddr != "" {
		t.Fatalf("TUN mode must not start the LocalProxy, got %q", st.LocalProxyAddr)
	}
	if !st.SessionVerified {
		t.Fatal("session_verified should be true after the in-tunnel probe")
	}
	if st.Endpoint == "" {
		t.Fatal("status should report the server endpoint in TUN mode")
	}
	if !rec.waitSaw(StateDataPlaneOperational, 2*time.Second) {
		t.Fatal("no DataPlaneOperational event")
	}

	// Adapter configuration comes from the session lease and the profile.
	if cfg.IPv4CIDR != "10.88.0.10/24" {
		t.Fatalf("adapter IPv4CIDR = %q, want 10.88.0.10/24", cfg.IPv4CIDR)
	}
	if cfg.MTU != 1100 {
		t.Fatalf("adapter MTU = %d, want 1100", cfg.MTU)
	}
	if cfg.Gateway != "10.88.0.1" {
		t.Fatalf("adapter gateway = %q, want 10.88.0.1", cfg.Gateway)
	}
	if len(cfg.DNS) != 1 || cfg.DNS[0] != "10.88.0.1" {
		t.Fatalf("adapter DNS = %v, want [10.88.0.1]", cfg.DNS)
	}
	if !cfg.DefaultRoute {
		t.Fatal("TUN mode should install the default route by default")
	}
	if len(cfg.BypassIPs) != 1 || cfg.BypassIPs[0] != "127.0.0.1" {
		t.Fatalf("bypass IPs = %v, want [127.0.0.1]", cfg.BypassIPs)
	}
	tunSt := c.TUN().Status()
	if !tunSt.Active || tunSt.AdapterName != "faketun0" || tunSt.IPv4CIDR != "10.88.0.10/24" || !tunSt.DefaultRoute {
		t.Fatalf("tunnel status = %+v", tunSt)
	}

	// OS -> adapter -> tun channel -> server -> reply -> adapter.
	req := icmpEchoToGateway("10.88.0.10", "10.88.0.1", 0x4242, 7)
	dev.inject(req)
	select {
	case rep := <-dev.writeCh:
		if len(rep) < 28 || rep[0]>>4 != 4 || rep[9] != 1 {
			t.Fatalf("adapter got a non-ICMP packet: %x", rep)
		}
		if rep[20] != 0 { // echo reply
			t.Fatalf("ICMP type = %d, want 0 (echo reply)", rep[20])
		}
		if net.IP(rep[12:16]).String() != "10.88.0.1" || net.IP(rep[16:20]).String() != "10.88.0.10" {
			t.Fatalf("reply addresses = %s -> %s", net.IP(rep[12:16]), net.IP(rep[16:20]))
		}
		if id := binary.BigEndian.Uint16(rep[24:26]); id != 0x4242 {
			t.Fatalf("reply id = %#x, want 0x4242", id)
		}
		if seq := binary.BigEndian.Uint16(rep[26:28]); seq != 7 {
			t.Fatalf("reply seq = %d, want 7", seq)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no packet written back to the TUN adapter")
	}

	stats := c.Stats()
	if stats.Session == nil {
		t.Fatal("no session stats")
	}
	if stats.Session.TunTxFrames < 2 { // probe + the packet from the adapter
		t.Fatalf("tun_tx_frames = %d, want >= 2", stats.Session.TunTxFrames)
	}
	if stats.Session.TunRxFrames < 2 {
		t.Fatalf("tun_rx_frames = %d, want >= 2", stats.Session.TunRxFrames)
	}
	if stats.VPNIP != "10.88.0.10" {
		t.Fatalf("stats vpn_ip = %q, want 10.88.0.10", stats.VPNIP)
	}
	// Metrics report the tun channel counters in TUN mode.
	m := c.Metrics()
	if m.RxBytes == 0 || m.TxBytes == 0 {
		t.Fatalf("metrics rx/tx = %d/%d, want non-zero in TUN mode", m.RxBytes, m.TxBytes)
	}

	// Disconnect closes the adapter and clears the tunnel status.
	if err := c.Disconnect(); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	if !dev.isClosed() {
		t.Fatal("Disconnect must close the TUN adapter")
	}
	if c.TUN().Status().Active {
		t.Fatal("tunnel status still active after Disconnect")
	}
	st = c.Status()
	if st.State != StateDisconnected || st.ActiveTransport != "" || st.Endpoint != "" {
		t.Fatalf("status after disconnect: %+v", st)
	}
}

// TestTUNModeReconnectKeepsAdapterAndSwapsSession: when the server session
// dies the adapter stays up (same device, no second Activate, no address
// change because the lease is resumed), the controller reconnects and packets
// flow again on the new session.
func TestTUNModeReconnectKeepsAdapterAndSwapsSession(t *testing.T) {
	dp := newPongDataPlane(true)
	c, l, dev, _ := setupTUNController(t, dp)
	activations := 0
	inner := dev
	c.TUN().SetFactory(func(cc tunnel.Config) (tunnel.Device, error) {
		activations++
		return inner, nil
	})

	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitStateWithin(t, c, StateDataPlaneOperational, 15*time.Second)
	first := c.Stats()
	if first.Session == nil {
		t.Fatal("no session stats")
	}
	firstID := first.Session.SessionID

	// Kill the server side of the session.
	sessions := l.Sessions()
	if len(sessions) != 1 {
		t.Fatalf("server sessions = %d, want 1", len(sessions))
	}
	if err := sessions[0].Close(); err != nil {
		t.Fatalf("close server session: %v", err)
	}

	// The controller reconnects on its own.
	deadline := time.Now().Add(25 * time.Second)
	for {
		stats := c.Stats()
		if stats.State == StateDataPlaneOperational && stats.Reconnects >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no reconnect: state=%s stage=%s reconnects=%d last_error=%q",
				stats.State, stats.Stage, stats.Reconnects, c.Status().LastError)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if activations != 1 {
		t.Fatalf("TUN adapter activated %d times, want 1 (it must stay up across reconnects)", activations)
	}
	if dev.isClosed() {
		t.Fatal("TUN adapter was closed during reconnect")
	}
	if r := dev.reconfigured(); len(r) != 0 {
		t.Fatalf("adapter address changed on a resumed lease: %v", r)
	}
	second := c.Stats()
	if second.Session == nil || second.Session.SessionID == firstID {
		t.Fatalf("session was not replaced: %+v", second.Session)
	}
	if second.State != StateDataPlaneOperational || second.ActiveTransport != "webrtc_tun" {
		t.Fatalf("state after reconnect = %s/%s", second.State, second.ActiveTransport)
	}

	// Packets flow again on the new session through the same adapter.
	dev.inject(icmpEchoToGateway("10.88.0.10", "10.88.0.1", 0x5151, 9))
	select {
	case rep := <-dev.writeCh:
		if len(rep) < 28 || rep[20] != 0 || binary.BigEndian.Uint16(rep[26:28]) != 9 {
			t.Fatalf("unexpected reply after reconnect: %x", rep)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no reply through the new session after reconnect")
	}

	if err := c.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if !dev.isClosed() {
		t.Fatal("Disconnect after reconnect must close the adapter")
	}
}

// TestTUNLeaseChangeReconfiguresAdapter exercises the reconnect path where
// the resumed session comes back on a different lease: the adapter address
// must be moved, a failure must be reported, and an unchanged lease must not
// touch the adapter.
func TestTUNLeaseChangeReconfiguresAdapter(t *testing.T) {
	c := NewController()
	dev := newFakeTunDevice("faketun0")
	pump := newTunPump(dev)
	p := config.CanonicalProfile{VPNAddresses: config.VPNAddresses{IPv4CIDR: "10.88.0.0/24"}}

	c.mu.Lock()
	c.vpnIP = "10.88.0.10"
	c.mu.Unlock()
	info := transportiface.SessionInfo{VPNIP: "10.88.0.10"}
	if err := c.reconfigureTUNLease(pump, p, info); err != nil {
		t.Fatalf("same lease: %v", err)
	}
	if got := dev.reconfigured(); len(got) != 0 {
		t.Fatalf("same lease must not reconfigure the adapter: %v", got)
	}

	info.VPNIP = "10.88.0.23"
	if err := c.reconfigureTUNLease(pump, p, info); err != nil {
		t.Fatalf("lease change: %v", err)
	}
	if got := dev.reconfigured(); len(got) != 1 || got[0] != "10.88.0.23/24" {
		t.Fatalf("reconfigured = %v, want [10.88.0.23/24]", got)
	}
	if c.Stats().VPNIP != "10.88.0.23" {
		t.Fatalf("controller vpnIP = %q, want 10.88.0.23", c.Stats().VPNIP)
	}
	// A second call with the same lease is now a no-op.
	if err := c.reconfigureTUNLease(pump, p, info); err != nil {
		t.Fatalf("repeat: %v", err)
	}
	if got := dev.reconfigured(); len(got) != 1 {
		t.Fatalf("repeat call reconfigured again: %v", got)
	}

	// A failing Reconfigure is returned and leaves the controller lease alone.
	dev.mu.Lock()
	dev.reconfErr = errors.New("adapter busy")
	dev.mu.Unlock()
	info.VPNIP = "10.88.0.31"
	if err := c.reconfigureTUNLease(pump, p, info); err == nil {
		t.Fatal("expected reconfigure error")
	}
	if c.Stats().VPNIP != "10.88.0.23" {
		t.Fatalf("vpnIP changed despite failed reconfigure: %q", c.Stats().VPNIP)
	}
	// No session reported -> nothing to do.
	dev.mu.Lock()
	dev.reconfErr = nil
	dev.mu.Unlock()
	if err := c.reconfigureTUNLease(pump, p, transportiface.SessionInfo{}); err != nil {
		t.Fatalf("empty lease: %v", err)
	}
}

// TestTUNModeActivationFailureFallsBackToSystemProxy: TUN is the default mode
// for upn://v2 profiles. When the adapter cannot be created (not elevated,
// driver missing) the same session falls back to System Proxy: the connection
// reaches DataPlaneOperational with active_transport "webrtc", a LocalProxy
// address, the TUN adapter left inactive, status.fallback_reason explaining
// why, and a tun_fallback event for the UI.
func TestTUNModeActivationFailureFallsBackToSystemProxy(t *testing.T) {
	dp := newPongDataPlane(true)
	l := startWebRTCListener(t, dp)
	c, _ := newWebRTCController(t, l)
	c.TUN().SetFactory(func(cfg tunnel.Config) (tunnel.Device, error) {
		return nil, tunnel.ErrPermissionDenied
	})
	if err := c.SetMode(ModeTUN); err != nil {
		t.Fatal(err)
	}
	events := make(chan Event, 32)
	sub := c.Subscribe()
	go func() {
		for ev := range sub {
			select {
			case events <- ev:
			default:
			}
		}
	}()
	if err := c.Connect(""); err != nil {
		t.Fatal(err)
	}
	st := waitStateWithin(t, c, StateDataPlaneOperational, 15*time.Second)
	if st.Mode != ModeSystemProxy {
		t.Fatalf("mode = %q, want %q after TUN fallback", st.Mode, ModeSystemProxy)
	}
	if st.ActiveTransport != transportiface.TransportWebRTC {
		t.Fatalf("active_transport = %q, want %q", st.ActiveTransport, transportiface.TransportWebRTC)
	}
	if !st.SessionVerified {
		t.Fatal("session not verified after fallback")
	}
	for _, want := range []string{"tun_unavailable", "privileges"} {
		if !strings.Contains(st.FallbackReason, want) {
			t.Fatalf("fallback_reason = %q, want it to mention %q", st.FallbackReason, want)
		}
	}
	if st.LastError != "" {
		t.Fatalf("last_error = %q, want empty (fallback is not an error)", st.LastError)
	}
	if st.LocalProxyAddr == "" {
		t.Fatal("fallback exposed no LocalProxy address")
	}
	if c.TUN().Status().Active {
		t.Fatal("tunnel manager active after failed activation")
	}
	// The fallback event reaches subscribers.
	sawFallback := false
	deadline := time.After(2 * time.Second)
	for !sawFallback {
		select {
		case ev := <-events:
			if ev.Type == "tun_fallback" {
				if p, _ := ev.Payload.(string); !strings.Contains(p, "tun_unavailable") {
					t.Fatalf("tun_fallback payload = %v", ev.Payload)
				}
				sawFallback = true
			}
		case <-deadline:
			t.Fatal("no tun_fallback event emitted")
		}
	}
	// The LocalProxy on the fallback session carries real traffic (s-N stream).
	echo := rawTCPServer(t, func(conn net.Conn) {
		_, _ = io.Copy(conn, conn)
		_ = conn.Close()
	})
	conn := socks5Connect(t, st.LocalProxyAddr, echo)
	if _, err := conn.Write([]byte("fallback-data")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("fallback-data"))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "fallback-data" {
		t.Fatalf("echo through fallback proxy: %q, %v", buf, err)
	}
	_ = conn.Close()

	if err := c.Disconnect(); err != nil {
		t.Fatal(err)
	}
	after := c.Status()
	if after.State != StateDisconnected || after.FallbackReason != "" || after.LocalProxyAddr != "" {
		t.Fatalf("after disconnect: %+v", after)
	}
	// The session is closed on the server after disconnect.
	deadline2 := time.Now().Add(3 * time.Second)
	for len(l.Sessions()) != 0 {
		if time.Now().After(deadline2) {
			t.Fatalf("server sessions still open after disconnect: %d", len(l.Sessions()))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestDefaultModeIsTUN: a fresh controller defaults to TUN mode (the primary
// desktop transport for upn://v2 profiles since M8) and still offers System
// Proxy as the secondary mode.
func TestDefaultModeIsTUN(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	c := NewController()
	if got := c.Mode(); got != ModeTUN {
		t.Fatalf("default Mode() = %q, want %q", got, ModeTUN)
	}
	if got := c.Status().Mode; got != ModeTUN {
		t.Fatalf("Status().Mode = %q, want %q", got, ModeTUN)
	}
	if err := c.SetMode(ModeSystemProxy); err != nil {
		t.Fatalf("SetMode(system_proxy): %v", err)
	}
	if got := c.Mode(); got != ModeSystemProxy {
		t.Fatalf("Mode() = %q after switch", got)
	}
	if err := c.SetMode(ModeTUN); err != nil {
		t.Fatalf("SetMode(tun): %v", err)
	}
}

// TestTUNModeDefaultRouteCanBeDisabled: the lab switch keeps the adapter from
// installing catch-all routes.
func TestTUNModeDefaultRouteCanBeDisabled(t *testing.T) {
	dp := newPongDataPlane(true)
	c, _, _, cfg := setupTUNController(t, dp)
	c.SetTUNDefaultRoute(false)
	if err := c.Connect(""); err != nil {
		t.Fatal(err)
	}
	waitStateWithin(t, c, StateDataPlaneOperational, 15*time.Second)
	if cfg.DefaultRoute {
		t.Fatal("DefaultRoute = true, want false after SetTUNDefaultRoute(false)")
	}
	if c.TUN().Status().DefaultRoute {
		t.Fatal("tunnel status reports default route although disabled")
	}
	_ = c.Disconnect()
}

// TestFreshConnectSkipsStaleCredentialSlot: a new client process (same
// credentials, no resume token) that starts on the slot a live server session
// already holds must still connect: the controller walks the other credential
// slots when the server does not answer on the first one.
func TestFreshConnectSkipsStaleCredentialSlot(t *testing.T) {
	l := startWebRTCListener(t, newPongDataPlane(true))
	a, _ := newWebRTCController(t, l)
	a.setInitialSlotForTest(func() int { return 0 })
	if err := a.Connect(""); err != nil {
		t.Fatalf("A Connect: %v", err)
	}
	waitStateWithin(t, a, StateDataPlaneOperational, 15*time.Second)
	// A stays connected: its session holds slot 0's ufrag on the listener.

	// B is a fresh controller with the same client credentials, pinned to the
	// colliding slot 0 and a short auth timeout so the collision fails fast.
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	b := NewController()
	if err := b.SetTransport(TransportWebRTC); err != nil {
		t.Fatal(err)
	}
	b.SetWebRTCTransport(&authTimeoutTransport{
		inner: &webrtc.Transport{Dial: webrtc.DialConfig{
			IncludeLoopback: true,
			Timeouts:        webrtc.Timeouts{Keepalive: 2 * time.Second, Disconnected: 3 * time.Second, Failed: 4 * time.Second},
		}},
		authTimeout: 400 * time.Millisecond,
	})
	b.SetProbeTimeout(3 * time.Second)
	p := v2ProfileForListener(t, l, ctrlV2Token)
	if _, err := b.Profiles().Import(p); err != nil {
		t.Fatalf("import v2 profile: %v", err)
	}
	b.setInitialSlotForTest(func() int { return 0 })
	start := time.Now()
	if err := b.Connect(""); err != nil {
		t.Fatalf("B Connect: %v", err)
	}
	st := waitStateWithin(t, b, StateDataPlaneOperational, 15*time.Second)
	if st.ActiveTransport != "webrtc" {
		t.Fatalf("B active_transport = %q", st.ActiveTransport)
	}
	if elapsed := time.Since(start); elapsed < 400*time.Millisecond {
		t.Fatalf("B connected in %s without waiting out the colliding slot; the test is not exercising the retry", elapsed)
	}
	if n := len(l.Sessions()); n != 2 {
		t.Fatalf("listener sessions = %d, want 2 (A live, B new)", n)
	}
	_ = b.Disconnect()
	_ = a.Disconnect()
}

func TestPickInitialSlotInRange(t *testing.T) {
	c := NewController()
	for i := 0; i < 20; i++ {
		if s := c.pickInitialSlot(); s < 0 || s >= webrtc.CredentialSlots {
			t.Fatalf("pickInitialSlot() = %d out of range", s)
		}
	}
	c.setInitialSlotForTest(func() int { return 7 })
	if s := c.pickInitialSlot(); s != 7%webrtc.CredentialSlots {
		t.Fatalf("pinned slot = %d", s)
	}
	c.setInitialSlotForTest(func() int { return -3 })
	if s := c.pickInitialSlot(); s != 0 {
		t.Fatalf("negative slot = %d, want 0", s)
	}
}

// authTimeoutTransport delegates to the real WebRTC transport but shortens the
// per-attempt auth timeout so a colliding slot fails fast in tests.
type authTimeoutTransport struct {
	inner       transportiface.Transport
	authTimeout time.Duration
}

func (a *authTimeoutTransport) Name() string { return a.inner.Name() }

func (a *authTimeoutTransport) Connect(ctx context.Context, cfg transportiface.SessionConfig) (transportiface.Session, error) {
	cfg.AuthTimeout = a.authTimeout
	return a.inner.Connect(ctx, cfg)
}
