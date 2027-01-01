package controller

import (
	"context"
	"net"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/netmemory"
	"github.com/upn-network/upn/core/go/internal/smarttun"
	"github.com/upn-network/upn/core/go/internal/webrtc"
	"github.com/upn-network/upn/core/go/tunnel"
)

// newSmartTunTestController returns a controller with a hermetic config
// directory and memory file, so mode and settings never touch the real ones.
func newSmartTunTestController(t *testing.T, memPath string) *Controller {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv(netmemory.PathEnv, memPath)
	t.Setenv(netmemory.NetworkKeyEnv, "testnet")
	t.Setenv(netmemory.OffEnv, "")
	return NewController()
}

func TestDefaultConnectionMode(t *testing.T) {
	cases := map[string]ConnectionMode{
		"windows": ModeSmartTun,
		"android": ModeSmartTun,
		"linux":   ModeTUN,
		"darwin":  ModeTUN,
		"freebsd": ModeTUN,
	}
	for goos, want := range cases {
		if got := defaultConnectionMode(goos); got != want {
			t.Errorf("defaultConnectionMode(%q) = %q, want %q", goos, got, want)
		}
	}
}

func TestStoredModeWinsOverDefault(t *testing.T) {
	dir := t.TempDir()
	// A stored choice that differs from the Linux default is kept.
	memPath := filepath.Join(dir, "stored-smart-tun.json")
	if err := netmemory.Open(memPath).SetMode("smart_tun"); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	if got := newSmartTunTestController(t, memPath).Mode(); got != ModeSmartTun {
		t.Fatalf("Mode() with stored smart_tun = %q, want smart_tun", got)
	}

	memPath = filepath.Join(dir, "stored-tun.json")
	if err := netmemory.Open(memPath).SetMode("tun"); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	if got := newSmartTunTestController(t, memPath).Mode(); got != ModeTUN {
		t.Fatalf("Mode() with stored tun = %q, want tun", got)
	}

	memPath = filepath.Join(dir, "stored-system-proxy.json")
	if err := netmemory.Open(memPath).SetMode("system_proxy"); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	if got := newSmartTunTestController(t, memPath).Mode(); got != ModeSystemProxy {
		t.Fatalf("Mode() with stored system_proxy = %q, want system_proxy", got)
	}

	// An unknown stored value (for example a mode of a newer version) falls
	// back to the platform default.
	memPath = filepath.Join(dir, "stored-unknown.json")
	if err := netmemory.Open(memPath).SetMode("quantum_tunnel"); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	if got, want := newSmartTunTestController(t, memPath).Mode(), defaultConnectionMode(runtime.GOOS); got != want {
		t.Fatalf("Mode() with unknown stored mode = %q, want the default %q", got, want)
	}
}

// TestStoredDesyncModeMigratesToSmartTun: a settings file written by UPN 2.0
// before Smart TUN (mode "desync") loads as Smart TUN and the file is rewritten
// with the new mode, so an upgraded client keeps a working default.
func TestStoredDesyncModeMigratesToSmartTun(t *testing.T) {
	dir := t.TempDir()
	memPath := filepath.Join(dir, "legacy.json")
	if err := netmemory.Open(memPath).SetMode("desync"); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	c := newSmartTunTestController(t, memPath)
	if got := c.Mode(); got != ModeSmartTun {
		t.Fatalf("Mode() with legacy stored desync = %q, want smart_tun", got)
	}
	if got := netmemory.Open(memPath).Mode(); got != "smart_tun" {
		t.Fatalf("persisted mode after migration = %q, want smart_tun", got)
	}
	if got := c.Status().Mode; got != ModeSmartTun {
		t.Fatalf("Status().Mode = %q, want smart_tun", got)
	}
}

func TestSetModePersistsAcrossControllers(t *testing.T) {
	memPath := filepath.Join(t.TempDir(), "endpoint-memory.json")
	c := newSmartTunTestController(t, memPath)
	if err := c.SetMode(ModeSmartTun); err != nil {
		t.Fatalf("SetMode(smart_tun): %v", err)
	}
	if got := netmemory.Open(memPath).Mode(); got != "smart_tun" {
		t.Fatalf("persisted mode = %q, want smart_tun", got)
	}
	again := newSmartTunTestController(t, memPath)
	if got := again.Mode(); got != ModeSmartTun {
		t.Fatalf("Mode() of a new controller = %q, want smart_tun", got)
	}
	if err := again.SetMode(ModeTUN); err != nil {
		t.Fatalf("SetMode(tun): %v", err)
	}
	third := newSmartTunTestController(t, memPath)
	if got := third.Mode(); got != ModeTUN {
		t.Fatalf("Mode() after storing tun = %q, want tun", got)
	}
	// The removed "desync" mode is accepted as an alias of Smart TUN, so an
	// older UI migrates instead of failing.
	if err := third.SetMode(ConnectionMode("desync")); err != nil {
		t.Fatalf("SetMode(desync alias): %v", err)
	}
	if got := third.Mode(); got != ModeSmartTun {
		t.Fatalf("Mode() after SetMode(desync) = %q, want smart_tun", got)
	}
	if err := third.SetMode(ConnectionMode("bogus")); err == nil {
		t.Fatal("SetMode(bogus) succeeded")
	}
	if got := third.Mode(); got != ModeSmartTun {
		t.Fatalf("Mode() after a rejected SetMode = %q, want smart_tun", got)
	}
}

func TestSmartTunConfigPersistsAndDefaults(t *testing.T) {
	memPath := filepath.Join(t.TempDir(), "endpoint-memory.json")
	c := newSmartTunTestController(t, memPath)
	def := smarttun.DefaultConfigForGOOS(runtime.GOOS)
	if got := c.SmartTunConfig(); got != def {
		t.Fatalf("default SmartTunConfig() = %+v, want %+v", got, def)
	}
	cfg := smarttun.Config{Strategy: smarttun.StrategyJunk, HandshakeMTU: 48, FakeTTL: 6, JunkCount: 4}
	if err := c.SetSmartTunConfig(cfg); err != nil {
		t.Fatalf("SetSmartTunConfig: %v", err)
	}
	again := newSmartTunTestController(t, memPath)
	if got := again.SmartTunConfig(); got != cfg {
		t.Fatalf("SmartTunConfig() after restart = %+v, want %+v", got, cfg)
	}
	// Zero values are normalised to the defaults before storing.
	if err := again.SetSmartTunConfig(smarttun.Config{}); err != nil {
		t.Fatalf("SetSmartTunConfig(zero): %v", err)
	}
	if got := again.SmartTunConfig(); got != smarttun.DefaultConfig() {
		t.Fatalf("SmartTunConfig() after zero config = %+v, want %+v", got, smarttun.DefaultConfig())
	}
	// Out-of-range values are rejected.
	if err := again.SetSmartTunConfig(smarttun.Config{Strategy: "nope"}); err == nil {
		t.Fatal("SetSmartTunConfig with unknown strategy succeeded")
	}
}

// TestSmartTunModeConnectsThroughWebRTCTUN: Smart TUN is the WebRTC TUN flow
// with the Smart TUN settings attached to the dial. Against the in-process
// WebRTC listener (fragmented/disordered handshake) the connection reaches
// DataPlaneOperational with active_transport "webrtc_tun", the mode stays
// smart_tun, and a packet flows through the TUN channel both ways.
func TestSmartTunModeConnectsThroughWebRTCTUN(t *testing.T) {
	dp := newPongDataPlane(true)
	l := startWebRTCListener(t, dp)
	c, _ := newWebRTCController(t, l)
	dev := newFakeTunDevice("smarttun0")
	c.TUN().SetFactory(func(cfg tunnel.Config) (tunnel.Device, error) {
		return dev, nil
	})
	if err := c.SetMode(ModeSmartTun); err != nil {
		t.Fatalf("SetMode(smart_tun): %v", err)
	}
	if err := c.SetSmartTunConfig(smarttun.Config{Strategy: smarttun.StrategyDisorder, HandshakeMTU: 64, FakeTTL: 4}); err != nil {
		t.Fatalf("SetSmartTunConfig: %v", err)
	}
	// The dial must carry the Smart TUN settings while the mode is Smart TUN.
	tr := c.transportForDial()
	wt, ok := tr.(*webrtc.Transport)
	if !ok || wt.SmartTun == nil || wt.SmartTun.Strategy != smarttun.StrategyDisorder || wt.SmartTun.HandshakeMTU != 64 {
		t.Fatalf("transportForDial() in Smart TUN mode = %+v, want SmartTun disorder/64", tr)
	}
	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	st := waitStateWithin(t, c, StateDataPlaneOperational, 15*time.Second)
	if st.Mode != ModeSmartTun {
		t.Fatalf("status mode = %q, want smart_tun", st.Mode)
	}
	if st.Transport != TransportWebRTC {
		t.Fatalf("status transport = %q, want webrtc", st.Transport)
	}
	if st.ActiveTransport != "webrtc_tun" {
		t.Fatalf("active_transport = %q, want webrtc_tun", st.ActiveTransport)
	}
	if st.LocalProxyAddr != "" {
		t.Fatalf("Smart TUN must not start the LocalProxy, got %q", st.LocalProxyAddr)
	}
	// OS -> adapter -> tun channel -> server -> reply -> adapter.
	dev.inject(icmpEchoToGateway("10.88.0.10", "10.88.0.1", 0x5151, 3))
	select {
	case rep := <-dev.writeCh:
		if len(rep) < 28 || rep[9] != 1 || rep[20] != 0 {
			t.Fatalf("adapter got an unexpected packet: %x", rep)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no packet written back to the TUN adapter in Smart TUN mode")
	}
	// Ping works: Smart TUN has a real WebRTC session behind it.
	if res := c.Ping(); !res.OK {
		t.Fatalf("Ping in Smart TUN mode = %+v, want ok", res)
	}
	if err := c.Disconnect(); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	if !dev.isClosed() {
		t.Fatal("Disconnect must close the TUN adapter")
	}
	// Plain TUN mode must not carry the Smart TUN settings.
	if err := c.SetMode(ModeTUN); err != nil {
		t.Fatalf("SetMode(tun): %v", err)
	}
	if wt, ok := c.transportForDial().(*webrtc.Transport); !ok || wt.SmartTun != nil {
		t.Fatalf("transportForDial() in TUN mode = %+v, want nil SmartTun", wt)
	}
}

// TestSmartTunRequiresProfile: unlike the removed standalone Desync mode,
// Smart TUN is a tunnel to the user's server and needs an active profile.
func TestSmartTunRequiresProfile(t *testing.T) {
	memPath := filepath.Join(t.TempDir(), "endpoint-memory.json")
	c := newSmartTunTestController(t, memPath)
	if err := c.SetMode(ModeSmartTun); err != nil {
		t.Fatalf("SetMode(smart_tun): %v", err)
	}
	if err := c.Connect(""); err == nil {
		t.Fatal("Connect in Smart TUN mode without a profile succeeded")
	}
	res := c.TestSmartTun(context.Background(), nil)
	if res.OK || res.Stage != StageProfileInvalid {
		t.Fatalf("TestSmartTun without a profile = %+v, want ok=false stage=profile_invalid", res)
	}
}

// TestSmartTunSettingsRefusedWhileConnected: the running session keeps the
// settings it started with.
func TestSmartTunSettingsRefusedWhileConnected(t *testing.T) {
	dp := newPongDataPlane(true)
	l := startWebRTCListener(t, dp)
	c, _ := newWebRTCController(t, l)
	dev := newFakeTunDevice("smarttun1")
	c.TUN().SetFactory(func(cfg tunnel.Config) (tunnel.Device, error) {
		return dev, nil
	})
	if err := c.SetMode(ModeSmartTun); err != nil {
		t.Fatalf("SetMode(smart_tun): %v", err)
	}
	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitStateWithin(t, c, StateDataPlaneOperational, 15*time.Second)
	if err := c.SetSmartTunConfig(smarttun.Config{Strategy: smarttun.StrategyFake}); err == nil {
		t.Fatal("SetSmartTunConfig while connected succeeded")
	}
	_ = c.Disconnect()
	if err := c.SetSmartTunConfig(smarttun.Config{Strategy: smarttun.StrategyFake}); err != nil {
		t.Fatalf("SetSmartTunConfig after disconnect: %v", err)
	}
}

// TestTestSmartTunRealHandshake: the "Test" button of the Smart TUN settings
// runs a real Smart TUN WebRTC handshake to the active profile's server and
// reports ok with the stage and RTT, without touching the controller state or
// the TUN adapter.
func TestTestSmartTunRealHandshake(t *testing.T) {
	dp := newPongDataPlane(true)
	l := startWebRTCListener(t, dp)
	c, _ := newWebRTCController(t, l)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// The fake strategy sends a low-TTL fake ClientHello first; on loopback the
	// TTL never expires, so the in-process server would see the fake too (the
	// phase-1 tests cover it through a relay that drops the first datagram).
	for _, strategy := range []smarttun.Strategy{smarttun.StrategySplit, smarttun.StrategyDisorder, smarttun.StrategyJunk} {
		cfg := smarttun.Config{Strategy: strategy, HandshakeMTU: 64, FakeTTL: 4}
		res := c.TestSmartTun(ctx, &cfg)
		if !res.OK {
			t.Fatalf("TestSmartTun(%s) = %+v, want ok", strategy, res)
		}
		if res.RTTMs < 1 {
			t.Fatalf("TestSmartTun(%s) rtt_ms = %d, want >= 1", strategy, res.RTTMs)
		}
		if res.Stage != "data_plane_operational" {
			t.Fatalf("TestSmartTun(%s) stage = %q", strategy, res.Stage)
		}
	}
	// The test never changes the controller state.
	st := c.Status()
	if st.State != StateDisconnected || st.ActiveTransport != "" {
		t.Fatalf("status after TestSmartTun = %+v, want disconnected", st)
	}
	// A transport that cannot reach any endpoint reports ok=false with a stage.
	c2, _ := newWebRTCController(t, l)
	tr := webrtc.NewTransport()
	tr.Dial.IncludeLoopback = true
	tr.EndpointLock = "127.0.0.1:1"
	tr.AttemptTimeout = 300 * time.Millisecond
	c2.SetWebRTCTransport(tr)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	cfg := smarttun.Config{Strategy: smarttun.StrategyDisorder, HandshakeMTU: 64}
	res := c2.TestSmartTun(ctx2, &cfg)
	if res.OK {
		t.Fatalf("TestSmartTun to a closed endpoint = %+v, want ok=false", res)
	}
	if res.Detail == "" {
		t.Fatal("failed TestSmartTun has an empty detail")
	}
}

// TestSmartTunModeFallbackKeepsSmartTun: when the TUN adapter cannot be
// activated Smart TUN falls back to System Proxy on the same WebRTC session
// (like TUN mode), reports the reason, and keeps the requested mode so the
// next connect tries Smart TUN again.
func TestSmartTunModeFallbackKeepsSmartTun(t *testing.T) {
	dp := newPongDataPlane(true)
	l := startWebRTCListener(t, dp)
	c, _ := newWebRTCController(t, l)
	c.TUN().SetFactory(func(cfg tunnel.Config) (tunnel.Device, error) {
		return nil, tunnel.ErrNoLease
	})
	if err := c.SetMode(ModeSmartTun); err != nil {
		t.Fatalf("SetMode(smart_tun): %v", err)
	}
	rec := recordStates(c)
	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	st := waitStateWithin(t, c, StateDataPlaneOperational, 15*time.Second)
	if st.FallbackReason == "" {
		t.Fatalf("status = %+v, want a fallback reason", st)
	}
	if st.Mode != ModeSystemProxy {
		t.Fatalf("effective status mode = %q, want system_proxy while fallen back", st.Mode)
	}
	if st.ActiveTransport != TransportWebRTC {
		t.Fatalf("active_transport = %q, want webrtc", st.ActiveTransport)
	}
	_ = c.Disconnect()
	// The requested preference is kept: the next connect tries Smart TUN again.
	if got := c.Mode(); got != ModeSmartTun {
		t.Fatalf("Mode() after disconnect = %q, want smart_tun", got)
	}
	if !rec.waitSaw(StateDataPlaneOperational, 2*time.Second) {
		t.Fatal("no DataPlaneOperational event")
	}
}

// TestSmartTunMetricsUseTunCounters: in Smart TUN mode Metrics report the tun
// channel counters of the session (the LocalProxy is not in the path).
func TestSmartTunMetricsUseTunCounters(t *testing.T) {
	dp := newPongDataPlane(true)
	l := startWebRTCListener(t, dp)
	c, _ := newWebRTCController(t, l)
	dev := newFakeTunDevice("smarttun2")
	c.TUN().SetFactory(func(cfg tunnel.Config) (tunnel.Device, error) {
		return dev, nil
	})
	if err := c.SetMode(ModeSmartTun); err != nil {
		t.Fatalf("SetMode(smart_tun): %v", err)
	}
	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitStateWithin(t, c, StateDataPlaneOperational, 15*time.Second)
	dev.inject(icmpEchoToGateway("10.88.0.10", "10.88.0.1", 0x6161, 1))
	select {
	case <-dev.writeCh:
	case <-time.After(5 * time.Second):
		t.Fatal("no reply through the TUN channel")
	}
	m := c.Metrics()
	if m.RxBytes == 0 || m.TxBytes == 0 {
		t.Fatalf("metrics rx/tx = %d/%d, want non-zero in Smart TUN mode", m.RxBytes, m.TxBytes)
	}
	if m.ActiveTransport != "webrtc_tun" {
		t.Fatalf("metrics active_transport = %q, want webrtc_tun", m.ActiveTransport)
	}
	_ = c.Disconnect()
	_ = net.JoinHostPort // keep the net import when the test is trimmed
}
