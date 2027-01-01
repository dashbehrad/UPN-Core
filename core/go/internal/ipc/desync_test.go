package ipc

import (
	"path/filepath"
	"testing"

	"github.com/upn-network/upn/core/go/internal/controller"
	"github.com/upn-network/upn/core/go/internal/desync"
	"github.com/upn-network/upn/core/go/internal/netmemory"
)

// TestIPCModeDesync covers set_mode with "desync": the mode is accepted, the
// status reports it, it is persisted in the memory file and an unknown mode is
// still rejected without changing anything.
func TestIPCModeDesync(t *testing.T) {
	memPath := filepath.Join(t.TempDir(), "endpoint-memory.json")
	t.Setenv(netmemory.PathEnv, memPath)
	t.Setenv(netmemory.NetworkKeyEnv, "testnet")
	t.Setenv(netmemory.OffEnv, "")
	c, _ := newIPCClient(t)

	var st struct {
		Mode string `json:"mode"`
	}
	c.doOK("set_mode", map[string]string{"mode": "desync"}, &st)
	if st.Mode != "desync" {
		t.Fatalf("status mode after set_mode desync = %q, want desync", st.Mode)
	}
	if got := netmemory.Open(memPath).Mode(); got != "desync" {
		t.Fatalf("persisted mode = %q, want desync", got)
	}

	c.doOK("get_mode", nil, &st)
	if st.Mode != "desync" {
		t.Fatalf("get_mode = %q, want desync", st.Mode)
	}

	bad := c.do("set_mode", map[string]string{"mode": "bogus"})
	if bad.Success || bad.Error == nil || bad.Error.Code != "TunnelInitializationFailed" {
		t.Fatalf("invalid mode response = %+v, want TunnelInitializationFailed", bad)
	}
	c.doOK("get_mode", nil, &st)
	if st.Mode != "desync" {
		t.Fatalf("mode after a rejected set_mode = %q, want desync", st.Mode)
	}

	c.doOK("set_mode", map[string]string{"mode": "tun"}, &st)
	if st.Mode != "tun" {
		t.Fatalf("status mode after set_mode tun = %q, want tun", st.Mode)
	}
	if got := netmemory.Open(memPath).Mode(); got != "tun" {
		t.Fatalf("persisted mode = %q, want tun", got)
	}
}

// TestIPCDESyncSettings covers get_desync and set_desync: the defaults, a
// round trip with normalization, persistence in the memory file, and the
// rejection of invalid values without changing the stored settings.
func TestIPCDESyncSettings(t *testing.T) {
	memPath := filepath.Join(t.TempDir(), "endpoint-memory.json")
	t.Setenv(netmemory.PathEnv, memPath)
	t.Setenv(netmemory.NetworkKeyEnv, "testnet")
	t.Setenv(netmemory.OffEnv, "")
	c, _ := newIPCClient(t)

	var cfg desync.Config
	c.doOK("get_desync", nil, &cfg)
	if cfg != desync.DefaultConfig() {
		t.Fatalf("default get_desync = %+v, want %+v", cfg, desync.DefaultConfig())
	}

	// Unset fields (ttl 0) take their defaults, values are trimmed and
	// lower-cased.
	c.doOK("set_desync", map[string]any{
		"mode":       " Fake ",
		"split_mode": "sni",
		"fake_sni":   " example.com ",
		"ttl":        0,
	}, &cfg)
	want := desync.Config{Mode: desync.ModeFake, SplitMode: "sni", FakeSNI: "example.com", TTL: desync.DefaultTTL, DNS: desync.DefaultDNS}
	if cfg != want {
		t.Fatalf("set_desync result = %+v, want %+v", cfg, want)
	}
	if got := netmemory.Open(memPath).Desync(); got == nil || *got != want {
		t.Fatalf("persisted desync = %+v, want %+v", got, want)
	}

	c.doOK("get_desync", nil, &cfg)
	if cfg != want {
		t.Fatalf("get_desync = %+v, want %+v", cfg, want)
	}

	for _, badCfg := range []map[string]any{
		{"mode": "bogus"},
		{"mode": "split", "split_mode": "sideways"},
		{"mode": "fake", "fake_sni": "1.1.1.1"},
		{"ttl": 300},
	} {
		bad := c.do("set_desync", badCfg)
		if bad.Success || bad.Error == nil || bad.Error.Code != "InvalidRequest" {
			t.Fatalf("set_desync %v = %+v, want InvalidRequest", badCfg, bad)
		}
	}
	c.doOK("get_desync", nil, &cfg)
	if cfg != want {
		t.Fatalf("get_desync after rejected values = %+v, want %+v", cfg, want)
	}

	// The stored settings are loaded by a new controller.
	if got := controller.NewController().DesyncConfig(); got != want {
		t.Fatalf("DesyncConfig of a new controller = %+v, want %+v", got, want)
	}
}
