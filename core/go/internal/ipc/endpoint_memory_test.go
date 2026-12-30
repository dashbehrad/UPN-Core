package ipc

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/upn-network/upn/core/go/internal/netmemory"
)

// TestIPCEndpointMemoryAndLock covers get_endpoint_memory and
// set_endpoint_lock: the summary is returned with a non-null candidates list,
// a lock set through IPC is normalized, persisted in the memory file, echoed
// back, and cleared by "auto"; an invalid lock is rejected with
// InvalidRequest and changes nothing.
func TestIPCEndpointMemoryAndLock(t *testing.T) {
	memPath := filepath.Join(t.TempDir(), "endpoint-memory.json")
	t.Setenv(netmemory.PathEnv, memPath)
	t.Setenv(netmemory.NetworkKeyEnv, "testnet")
	t.Setenv(netmemory.LockEnv, "")
	t.Setenv(netmemory.OffEnv, "")
	c, _ := newIPCClient(t)

	var sum netmemory.Summary
	c.doOK("get_endpoint_memory", nil, &sum)
	if sum.Network != "testnet" {
		t.Fatalf("memory network = %q, want testnet", sum.Network)
	}
	if sum.Candidates == nil || len(sum.Candidates) != 0 {
		t.Fatalf("candidates = %#v, want an empty non-null list", sum.Candidates)
	}
	if sum.Lock != "" || sum.LastWinner != "" {
		t.Fatalf("fresh memory = %+v, want no lock and no winner", sum)
	}
	// Raw JSON: candidates must be [] and not null (the Rust/Android clients
	// decode it as a list).
	resp := c.do("get_endpoint_memory", nil)
	b, _ := json.Marshal(resp.Result)
	if !strings.Contains(string(b), `"candidates":[]`) {
		t.Fatalf("get_endpoint_memory JSON = %s, want candidates:[]", b)
	}

	// Set a lock; the leading/trailing spaces are normalized away and the
	// updated summary is returned.
	c.doOK("set_endpoint_lock", map[string]string{"lock": " 8443 "}, &sum)
	if sum.Lock != "8443" {
		t.Fatalf("lock after set = %q, want 8443", sum.Lock)
	}
	if sum.Network != "testnet" || sum.Candidates == nil {
		t.Fatalf("summary after set = %+v", sum)
	}
	c.doOK("get_endpoint_memory", nil, &sum)
	if sum.Lock != "8443" {
		t.Fatalf("lock from get_endpoint_memory = %q, want 8443", sum.Lock)
	}
	if got := netmemory.Open(memPath).Summary("testnet").Lock; got != "8443" {
		t.Fatalf("persisted lock = %q, want 8443", got)
	}

	// An invalid lock (whitespace inside) is rejected and changes nothing.
	bad := c.do("set_endpoint_lock", map[string]string{"lock": "8443 8443"})
	if bad.Success || bad.Error == nil || bad.Error.Code != "InvalidRequest" {
		t.Fatalf("invalid lock response = %+v", bad)
	}
	c.doOK("get_endpoint_memory", nil, &sum)
	if sum.Lock != "8443" {
		t.Fatalf("lock after rejected value = %q, want 8443", sum.Lock)
	}

	// "auto" clears the lock, in memory and on disk.
	var cleared netmemory.Summary
	c.doOK("set_endpoint_lock", map[string]string{"lock": "auto"}, &cleared)
	if cleared.Lock != "" {
		t.Fatalf("lock after auto = %q, want empty", cleared.Lock)
	}
	if cleared.Candidates == nil {
		t.Fatalf("candidates after auto = null, want an empty list")
	}
	if got := netmemory.Open(memPath).Summary("testnet").Lock; got != "" {
		t.Fatalf("persisted lock after auto = %q, want empty", got)
	}
}
