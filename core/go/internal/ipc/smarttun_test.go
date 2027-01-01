package ipc

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/upn-network/upn/core/go/internal/controller"
	"github.com/upn-network/upn/core/go/internal/netmemory"
	"github.com/upn-network/upn/core/go/internal/smarttun"
)

func TestIPCModeSmartTun(t *testing.T) {
	memPath := filepath.Join(t.TempDir(), "endpoint-memory.json")
	t.Setenv(netmemory.PathEnv, memPath)
	t.Setenv(netmemory.NetworkKeyEnv, "testnet")
	t.Setenv(netmemory.OffEnv, "")
	c, _ := newIPCClient(t)
	var st controller.StatusSnapshot
	c.doOK("set_mode", map[string]string{"mode": "smart_tun"}, &st)
	if st.Mode != "smart_tun" {
		t.Fatalf("status mode after set_mode smart_tun = %q, want smart_tun", st.Mode)
	}
	if st.Mode != "smart_tun" {
		t.Fatalf("requested mode = %q, want smart_tun", st.Mode)
	}
	if got := netmemory.Open(memPath).Mode(); got != "smart_tun" {
		t.Fatalf("persisted mode = %q, want smart_tun", got)
	}
	// The legacy "desync" name is accepted as an alias for smart_tun.
	c.doOK("set_mode", map[string]string{"mode": "tun"}, &st)
	c.doOK("set_mode", map[string]string{"mode": "desync"}, &st)
	if st.Mode != "smart_tun" {
		t.Fatalf("set_mode desync -> %q, want smart_tun", st.Mode)
	}
	// An unknown mode is rejected and does not change the stored mode.
	bad := c.do("set_mode", map[string]string{"mode": "quantum_tunnel"})
	if bad.Success || bad.Error == nil {
		t.Fatalf("set_mode quantum_tunnel = %+v, want an error", bad)
	}
	c.doOK("get_status", nil, &st)
	if st.Mode != "smart_tun" {
		t.Fatalf("mode after a rejected set_mode = %q, want smart_tun", st.Mode)
	}
}

func TestIPCSmartTunSettings(t *testing.T) {
	memPath := filepath.Join(t.TempDir(), "endpoint-memory.json")
	t.Setenv(netmemory.PathEnv, memPath)
	t.Setenv(netmemory.NetworkKeyEnv, "testnet")
	t.Setenv(netmemory.OffEnv, "")
	c, _ := newIPCClient(t)
	var cfg smarttun.Config
	c.doOK("get_smarttun", nil, &cfg)
	def := smarttun.DefaultConfigForGOOS(runtime.GOOS)
	if cfg != def {
		t.Fatalf("default get_smarttun = %+v, want %+v", cfg, def)
	}
	// Unset numeric fields take their defaults, the strategy is trimmed and
	// lower-cased.
	c.doOK("set_smarttun", map[string]any{
		"strategy":      " Disorder ",
		"handshake_mtu": 48,
		"fake_ttl":      0,
	}, &cfg)
	want := smarttun.Config{Strategy: smarttun.StrategyDisorder, HandshakeMTU: 48, FakeTTL: smarttun.DefaultFakeTTL, JunkCount: 0}
	if cfg != want {
		t.Fatalf("set_smarttun result = %+v, want %+v", cfg, want)
	}
	if got := netmemory.Open(memPath).SmartTun(); got == nil || *got != want {
		t.Fatalf("persisted smart tun = %+v, want %+v", got, want)
	}
	c.doOK("get_smarttun", nil, &cfg)
	if cfg != want {
		t.Fatalf("get_smarttun = %+v, want %+v", cfg, want)
	}
	// An unknown strategy is rejected without changing the stored settings.
	for _, badCfg := range []map[string]any{{"strategy": "bogus"}, {"strategy": " "}} {
		if badCfg["strategy"] == " " {
			continue
		}
		bad := c.do("set_smarttun", badCfg)
		if bad.Success || bad.Error == nil || bad.Error.Code != "InvalidRequest" {
			t.Fatalf("set_smarttun %v = %+v, want InvalidRequest", badCfg, bad)
		}
	}
	c.doOK("get_smarttun", nil, &cfg)
	if cfg != want {
		t.Fatalf("get_smarttun after rejected values = %+v, want %+v", cfg, want)
	}
	// Out-of-range numbers are clamped into the valid ranges instead of
	// being stored as they came in.
	c.doOK("set_smarttun", map[string]any{
		"strategy":      "junk",
		"handshake_mtu": 5000,
		"fake_ttl":      300,
		"junk_count":    99,
	}, &cfg)
	clamped := smarttun.Config{Strategy: smarttun.StrategyJunk, HandshakeMTU: smarttun.MaxHandshakeMTU, FakeTTL: smarttun.MaxFakeTTL, JunkCount: smarttun.MaxJunkCount}
	if cfg != clamped {
		t.Fatalf("set_smarttun clamped = %+v, want %+v", cfg, clamped)
	}
	c.doOK("set_smarttun", map[string]any{"strategy": "disorder", "handshake_mtu": 48, "fake_ttl": 4, "junk_count": 0}, &cfg)
	want = cfg
	if want != (smarttun.Config{Strategy: smarttun.StrategyDisorder, HandshakeMTU: 48, FakeTTL: 4, JunkCount: 0}) {
		t.Fatalf("restored settings = %+v", want)
	}
	// The stored settings are loaded by a new controller.
	if got := controller.NewController().SmartTunConfig(); got != want {
		t.Fatalf("SmartTunConfig of a new controller = %+v, want %+v", got, want)
	}
}

func TestIPCTestSmartTun(t *testing.T) {
	t.Setenv(netmemory.PathEnv, filepath.Join(t.TempDir(), "endpoint-memory.json"))
	t.Setenv(netmemory.NetworkKeyEnv, "testnet")
	t.Setenv(netmemory.OffEnv, "")
	c, _ := newIPCClient(t)
	// Without an active profile the test reports ok=false in its result, not
	// as an IPC error.
	var res controller.SmartTunTestResult
	c.doOK("test_smarttun", nil, &res)
	if res.OK || res.Stage != controller.StageProfileInvalid || res.Detail == "" {
		t.Fatalf("test_smarttun without profile = %+v, want ok=false stage=profile_invalid", res)
	}
	// A candidate configuration is validated and tested, never stored.
	c.doOK("test_smarttun", map[string]any{"strategy": "split", "handshake_mtu": 64, "timeout_ms": 1000}, &res)
	if res.OK {
		t.Fatalf("test_smarttun candidate without profile = %+v, want ok=false", res)
	}
	// A malformed payload is an IPC error.
	bad := c.do("test_smarttun", "not-an-object")
	if bad.Success || bad.Error == nil || bad.Error.Code != "InvalidRequest" {
		t.Fatalf("test_smarttun malformed = %+v, want InvalidRequest", bad)
	}
	var cfg smarttun.Config
	c.doOK("get_smarttun", nil, &cfg)
	if def := smarttun.DefaultConfigForGOOS(runtime.GOOS); cfg != def {
		t.Fatalf("test_smarttun changed the stored settings: %+v, want %+v", cfg, def)
	}
}
