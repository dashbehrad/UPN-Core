package ipc

import (
	"path/filepath"
	"testing"

	"github.com/upn-network/upn/core/go/internal/netmemory"
)

// TestIPCClientHello covers get_clienthello and set_clienthello: the default
// profile is "auto" with the accepted profiles listed, a set profile is
// normalised and persisted in the memory file, echoed back, and an unknown
// profile is rejected with InvalidRequest and changes nothing.
func TestIPCClientHello(t *testing.T) {
	memPath := filepath.Join(t.TempDir(), "endpoint-memory.json")
	t.Setenv(netmemory.PathEnv, memPath)
	t.Setenv(netmemory.NetworkKeyEnv, "testnet")
	t.Setenv(netmemory.OffEnv, "")
	c, _ := newIPCClient(t)

	var st struct {
		ClientHello string   `json:"clienthello"`
		Profiles    []string `json:"profiles"`
	}
	c.doOK("get_clienthello", nil, &st)
	if st.ClientHello != "auto" {
		t.Fatalf("default clienthello = %q, want auto", st.ClientHello)
	}
	want := []string{"auto", "chrome", "firefox", "off"}
	if len(st.Profiles) != len(want) {
		t.Fatalf("profiles = %v, want %v", st.Profiles, want)
	}
	for i := range want {
		if st.Profiles[i] != want[i] {
			t.Fatalf("profiles = %v, want %v", st.Profiles, want)
		}
	}

	c.doOK("set_clienthello", map[string]string{"profile": " Firefox "}, &st)
	if st.ClientHello != "firefox" {
		t.Fatalf("clienthello after set = %q, want firefox", st.ClientHello)
	}
	c.doOK("get_clienthello", nil, &st)
	if st.ClientHello != "firefox" {
		t.Fatalf("clienthello from get_clienthello = %q, want firefox", st.ClientHello)
	}
	if got := netmemory.Open(memPath).ClientHello(); got != "firefox" {
		t.Fatalf("persisted clienthello = %q, want firefox", got)
	}

	bad := c.do("set_clienthello", map[string]string{"profile": "safari"})
	if bad.Success || bad.Error == nil || bad.Error.Code != "InvalidRequest" {
		t.Fatalf("invalid profile response = %+v", bad)
	}
	c.doOK("get_clienthello", nil, &st)
	if st.ClientHello != "firefox" {
		t.Fatalf("clienthello after rejected value = %q, want firefox", st.ClientHello)
	}

	// "off" and "auto" round-trip too.
	c.doOK("set_clienthello", map[string]string{"profile": "off"}, &st)
	if st.ClientHello != "off" {
		t.Fatalf("clienthello after off = %q, want off", st.ClientHello)
	}
	c.doOK("set_clienthello", map[string]string{"profile": "auto"}, &st)
	if st.ClientHello != "auto" {
		t.Fatalf("clienthello after auto = %q, want auto", st.ClientHello)
	}
	if got := netmemory.Open(memPath).ClientHello(); got != "auto" {
		t.Fatalf("persisted clienthello after auto = %q, want auto", got)
	}
}
