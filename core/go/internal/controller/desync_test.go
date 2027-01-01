package controller

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/desync"
	"github.com/upn-network/upn/core/go/internal/netmemory"
	"github.com/upn-network/upn/core/go/tunnel"
)

// newDesyncTestController returns a controller with a hermetic config
// directory and memory file, so mode and settings never touch the real ones.
func newDesyncTestController(t *testing.T, memPath string) *Controller {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv(netmemory.PathEnv, memPath)
	t.Setenv(netmemory.NetworkKeyEnv, "testnet")
	t.Setenv(netmemory.OffEnv, "")
	return NewController()
}

// setupDesyncController returns a controller in Desync mode whose TUN manager
// hands out dev and records the config it was activated with. The default
// route stays off so the test never touches the sandbox routes.
func setupDesyncController(t *testing.T) (*Controller, *fakeTunDevice, *tunnel.Config) {
	t.Helper()
	memPath := filepath.Join(t.TempDir(), "endpoint-memory.json")
	c := newDesyncTestController(t, memPath)
	if err := c.SetMode(ModeDesync); err != nil {
		t.Fatalf("SetMode(desync): %v", err)
	}
	c.SetTUNDefaultRoute(false)
	dev := newFakeTunDevice("desync0")
	got := &tunnel.Config{}
	c.TUN().SetFactory(func(cfg tunnel.Config) (tunnel.Device, error) {
		*got = cfg
		return dev, nil
	})
	return c, dev, got
}

func TestDefaultConnectionMode(t *testing.T) {
	cases := map[string]ConnectionMode{
		"windows": ModeDesync,
		"android": ModeDesync,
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
	memPath := filepath.Join(dir, "stored-desync.json")
	if err := netmemory.Open(memPath).SetMode("desync"); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	if got := newDesyncTestController(t, memPath).Mode(); got != ModeDesync {
		t.Fatalf("Mode() with stored desync = %q, want desync", got)
	}

	memPath = filepath.Join(dir, "stored-tun.json")
	if err := netmemory.Open(memPath).SetMode("tun"); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	if got := newDesyncTestController(t, memPath).Mode(); got != ModeTUN {
		t.Fatalf("Mode() with stored tun = %q, want tun", got)
	}

	memPath = filepath.Join(dir, "stored-system-proxy.json")
	if err := netmemory.Open(memPath).SetMode("system_proxy"); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	if got := newDesyncTestController(t, memPath).Mode(); got != ModeSystemProxy {
		t.Fatalf("Mode() with stored system_proxy = %q, want system_proxy", got)
	}

	// An unknown stored value (for example a mode of a newer version) falls
	// back to the platform default.
	memPath = filepath.Join(dir, "stored-unknown.json")
	if err := netmemory.Open(memPath).SetMode("quantum_tunnel"); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	if got, want := newDesyncTestController(t, memPath).Mode(), defaultConnectionMode(runtime.GOOS); got != want {
		t.Fatalf("Mode() with unknown stored mode = %q, want the default %q", got, want)
	}
}

func TestSetModePersistsAcrossControllers(t *testing.T) {
	memPath := filepath.Join(t.TempDir(), "endpoint-memory.json")
	c := newDesyncTestController(t, memPath)
	if err := c.SetMode(ModeDesync); err != nil {
		t.Fatalf("SetMode(desync): %v", err)
	}
	if got := netmemory.Open(memPath).Mode(); got != "desync" {
		t.Fatalf("persisted mode = %q, want desync", got)
	}
	again := newDesyncTestController(t, memPath)
	if got := again.Mode(); got != ModeDesync {
		t.Fatalf("Mode() of a new controller = %q, want desync", got)
	}
	if err := again.SetMode(ModeTUN); err != nil {
		t.Fatalf("SetMode(tun): %v", err)
	}
	third := newDesyncTestController(t, memPath)
	if got := third.Mode(); got != ModeTUN {
		t.Fatalf("Mode() after storing tun = %q, want tun", got)
	}
	if err := third.SetMode(ConnectionMode("bogus")); err == nil {
		t.Fatal("SetMode(bogus) succeeded")
	}
	if got := third.Mode(); got != ModeTUN {
		t.Fatalf("Mode() after a rejected SetMode = %q, want tun", got)
	}
}

// TestDesyncModeConnectsWithoutProfile: Desync mode needs no imported or active
// profile. Connect brings up the TUN adapter with the fixed Desync layout,
// starts the user-space stack on it and publishes DataPlaneOperational with
// active_transport "desync".
func TestDesyncModeConnectsWithoutProfile(t *testing.T) {
	c, dev, cfg := setupDesyncController(t)
	if _, ok := c.Profiles().GetActive(); ok {
		t.Fatal("test setup: a profile is active")
	}
	rec := recordStates(c)

	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect in desync mode without a profile: %v", err)
	}
	st := waitStateWithin(t, c, StateDataPlaneOperational, 10*time.Second)
	if st.Mode != ModeDesync {
		t.Errorf("status mode = %q, want desync", st.Mode)
	}
	if st.ActiveTransport != "desync" {
		t.Errorf("active_transport = %q, want desync", st.ActiveTransport)
	}
	if st.Transport != TransportDesync {
		t.Errorf("transport = %q, want %q while desync is operational", st.Transport, TransportDesync)
	}
	if c.Transport() != TransportWebRTC {
		t.Errorf("Controller.Transport() = %q, want %q", c.Transport(), TransportWebRTC)
	}
	if st.Stage != StageDesync {
		t.Errorf("stage = %q, want %q", st.Stage, StageDesync)
	}
	if st.LocalProxyAddr != "" {
		t.Errorf("desync mode must not start the LocalProxy, got %q", st.LocalProxyAddr)
	}
	if !rec.waitSaw(StateDataPlaneOperational, 2*time.Second) {
		t.Error("no DataPlaneOperational event")
	}

	// The adapter was activated with the Desync layout.
	if cfg.IPv4CIDR != "198.18.0.1/30" {
		t.Errorf("adapter IPv4CIDR = %q, want 198.18.0.1/30", cfg.IPv4CIDR)
	}
	if cfg.Gateway != "198.18.0.2" {
		t.Errorf("adapter gateway = %q, want 198.18.0.2", cfg.Gateway)
	}
	if cfg.MTU != 1280 {
		t.Errorf("adapter MTU = %d, want 1280", cfg.MTU)
	}
	if len(cfg.DNS) != 1 || cfg.DNS[0] != desync.DefaultDNS {
		t.Errorf("adapter DNS = %v, want [%s]", cfg.DNS, desync.DefaultDNS)
	}
	if cfg.DefaultRoute {
		t.Error("adapter default route = true, want false after SetTUNDefaultRoute(false)")
	}
	if len(cfg.BypassIPs) != 0 {
		t.Errorf("adapter bypass IPs = %v, want none (desync sockets bypass by interface)", cfg.BypassIPs)
	}

	c.mu.RLock()
	runner := c.desyncRunner
	c.mu.RUnlock()
	if runner == nil {
		t.Fatal("c.desyncRunner is nil while desync mode is operational")
	}
	if !c.TUN().Status().Active {
		t.Error("tun status is not active in desync mode")
	}

	// Metrics reports the stack counters with no RTT; Ping has no VPN session
	// to probe; RunDiagnostics must not panic.
	m := c.Metrics()
	if m.ActiveTransport != "desync" {
		t.Errorf("metrics active_transport = %q, want desync", m.ActiveTransport)
	}
	if m.RTTMs != nil {
		t.Errorf("metrics RTT = %v, want nil in desync mode", *m.RTTMs)
	}
	if m.RxBytes != 0 || m.TxBytes != 0 {
		t.Errorf("metrics bytes rx=%d tx=%d before any traffic, want 0", m.RxBytes, m.TxBytes)
	}
	if p := c.Ping(); p.OK || !strings.Contains(p.Detail, "desync") {
		t.Errorf("Ping in desync mode = %+v, want OK=false with a desync detail", p)
	}
	if checks := c.RunDiagnostics(); len(checks) == 0 || checks[0].Name != "core_runtime" {
		t.Errorf("RunDiagnostics = %+v", checks)
	}

	// A second Connect while operational is refused, like any other mode.
	if err := c.Connect(""); err == nil {
		t.Error("Connect while DataPlaneOperational succeeded")
	}
	// Desync settings cannot change under a running stack.
	if err := c.SetDesyncConfig(desync.Config{Mode: desync.ModeOff}); err == nil {
		t.Error("SetDesyncConfig while connected succeeded")
	}

	if err := c.Disconnect(); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	st = c.Status()
	if st.State != StateDisconnected {
		t.Fatalf("state after Disconnect = %s, want Disconnected", st.State)
	}
	if st.ActiveTransport != "" {
		t.Errorf("active_transport after Disconnect = %q, want empty", st.ActiveTransport)
	}
	if st.Transport != TransportWebRTC {
		t.Errorf("transport after Disconnect = %q, want %q", st.Transport, TransportWebRTC)
	}
	c.mu.RLock()
	runner = c.desyncRunner
	c.mu.RUnlock()
	if runner != nil {
		t.Error("c.desyncRunner is not nil after Disconnect")
	}
	if !dev.isClosed() {
		t.Error("the TUN device was not closed by Disconnect")
	}
	if c.TUN().Status().Active {
		t.Error("tun status is still active after Disconnect")
	}
	if m := c.Metrics(); m.RxBytes != 0 || m.TxBytes != 0 {
		t.Errorf("metrics bytes after Disconnect rx=%d tx=%d, want 0", m.RxBytes, m.TxBytes)
	}
}

// TestDesyncModeIgnoresMissingProfile: a profile id that does not exist is not
// an error in Desync mode (there is no VPN server to authenticate to).
func TestDesyncModeIgnoresMissingProfile(t *testing.T) {
	c, _, _ := setupDesyncController(t)
	if err := c.Connect("no-such-profile"); err != nil {
		t.Fatalf("Connect with a missing profile in desync mode: %v", err)
	}
	waitStateWithin(t, c, StateDataPlaneOperational, 10*time.Second)
	if err := c.Disconnect(); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
}

// TestTUNModeStillNeedsAProfile: the desync exception does not leak into TUN
// mode, which still refuses to connect without an active profile.
func TestTUNModeStillNeedsAProfile(t *testing.T) {
	memPath := filepath.Join(t.TempDir(), "endpoint-memory.json")
	c := newDesyncTestController(t, memPath)
	if err := c.SetMode(ModeTUN); err != nil {
		t.Fatalf("SetMode(tun): %v", err)
	}
	err := c.Connect("")
	if err == nil || !strings.Contains(err.Error(), "no active profile selected") {
		t.Fatalf("Connect without a profile in TUN mode = %v, want the no-active-profile error", err)
	}
}

// TestDesyncModeTUNFailure: when the adapter cannot be activated the attempt
// fails with StageTUNFailed. There is no system-proxy fallback in Desync mode.
func TestDesyncModeTUNFailure(t *testing.T) {
	memPath := filepath.Join(t.TempDir(), "endpoint-memory.json")
	c := newDesyncTestController(t, memPath)
	if err := c.SetMode(ModeDesync); err != nil {
		t.Fatalf("SetMode(desync): %v", err)
	}
	c.TUN().SetFactory(func(cfg tunnel.Config) (tunnel.Device, error) {
		return nil, errors.New("no TUN driver")
	})
	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	st := waitStateWithin(t, c, StateError, 10*time.Second)
	if st.Stage != StageTUNFailed {
		t.Errorf("stage = %q, want %q", st.Stage, StageTUNFailed)
	}
	if !strings.Contains(st.LastError, "no TUN driver") {
		t.Errorf("last_error = %q, want the activation failure", st.LastError)
	}
	if st.Mode != ModeDesync {
		t.Errorf("mode after the failure = %q, want desync (no fallback to system proxy)", st.Mode)
	}
	if st.ActiveTransport != "" {
		t.Errorf("active_transport after the failure = %q, want empty", st.ActiveTransport)
	}
	if st.Transport != TransportWebRTC {
		t.Errorf("transport after the failure = %q, want %q", st.Transport, TransportWebRTC)
	}
	c.mu.RLock()
	runner := c.desyncRunner
	c.mu.RUnlock()
	if runner != nil {
		t.Error("c.desyncRunner is set after a failed activation")
	}
}

// TestDesyncConfigPersistsAndDefaults: the Desync settings round-trip, are
// persisted in the memory file, are loaded by a new controller, and an invalid
// stored configuration falls back to the defaults.
func TestDesyncConfigPersistsAndDefaults(t *testing.T) {
	memPath := filepath.Join(t.TempDir(), "endpoint-memory.json")
	c := newDesyncTestController(t, memPath)
	if got := c.DesyncConfig(); got != desync.DefaultConfigForGOOS(runtime.GOOS) {
		t.Fatalf("default DesyncConfig = %+v, want %+v", got, desync.DefaultConfigForGOOS(runtime.GOOS))
	}

	want := desync.Config{Mode: desync.ModeDisorder, SplitMode: "sni", FakeSNI: "example.org", TTL: 5, DNS: "1.1.1.1"}
	if err := c.SetDesyncConfig(want); err != nil {
		t.Fatalf("SetDesyncConfig: %v", err)
	}
	if got := c.DesyncConfig(); got != want {
		t.Fatalf("DesyncConfig = %+v, want %+v", got, want)
	}
	if stored := netmemory.Open(memPath).Desync(); stored == nil || *stored != want {
		t.Fatalf("persisted desync = %+v, want %+v", stored, want)
	}
	if got := newDesyncTestController(t, memPath).DesyncConfig(); got != want {
		t.Fatalf("DesyncConfig of a new controller = %+v, want %+v", got, want)
	}

	// A zero TTL is normalized to the default before it is validated/stored.
	if err := c.SetDesyncConfig(desync.Config{Mode: desync.ModeSplit}); err != nil {
		t.Fatalf("SetDesyncConfig(split): %v", err)
	}
	if got := c.DesyncConfig(); got.TTL != desync.DefaultTTL || got.SplitMode != desync.DefaultSplitMode || got.Mode != desync.ModeSplit || got.DNS != desync.DefaultDNS {
		t.Fatalf("normalized config = %+v", got)
	}

	if err := c.SetDesyncConfig(desync.Config{Mode: "bogus"}); err == nil {
		t.Fatal("SetDesyncConfig with an unknown mode succeeded")
	}
	if got := c.DesyncConfig(); got.Mode != desync.ModeSplit {
		t.Fatalf("config after a rejected change = %+v, want the previous split mode", got)
	}

	// A stored configuration that does not validate (hand-edited file, a mode
	// of another version) falls back to the defaults instead of breaking the
	// controller.
	badPath := filepath.Join(t.TempDir(), "bad-desync.json")
	if err := os.WriteFile(badPath, []byte(`{"version":1,"desync":{"mode":"bogus","ttl":300}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := newDesyncTestController(t, badPath).DesyncConfig(); got != desync.DefaultConfigForGOOS(runtime.GOOS) {
		t.Fatalf("DesyncConfig with an invalid stored config = %+v, want the defaults", got)
	}
}
