//go:build linux

package servervpn

import (
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/netpolicy"
)

// M20: the FORWARD rules must be scoped to the tunnel interface and the reply
// rule to established flows; the broad rules older releases installed are the
// ones removed.
func TestForwardRulesAreInterfaceScoped(t *testing.T) {
	const iface, subnet = "upn-srv0", "10.88.0.0/24"

	ipt := iptablesForwardRules(iface, subnet)
	if len(ipt) != 2 {
		t.Fatalf("iptablesForwardRules returned %d rules, want 2: %v", len(ipt), ipt)
	}
	out := strings.Join(ipt[0], " ")
	if !strings.Contains(out, "-i "+iface) || !strings.Contains(out, "-s "+subnet) {
		t.Fatalf("outbound rule is not scoped to the tunnel interface: %q", out)
	}
	if strings.Contains(out, "--ctstate") {
		t.Fatalf("outbound rule should not be stateful: %q", out)
	}
	in := strings.Join(ipt[1], " ")
	if !strings.Contains(in, "-o "+iface) || !strings.Contains(in, "-d "+subnet) {
		t.Fatalf("reply rule is not scoped to the tunnel interface: %q", in)
	}
	if !strings.Contains(in, "-m conntrack --ctstate ESTABLISHED,RELATED") {
		t.Fatalf("reply rule does not require an established flow: %q", in)
	}

	nft := nftForwardRules(iface, subnet)
	if len(nft) != 2 {
		t.Fatalf("nftForwardRules returned %d rules, want 2", len(nft))
	}
	n0 := strings.Join(nft[0], " ")
	if !strings.Contains(n0, "iifname "+iface) || !strings.Contains(n0, "ip saddr "+subnet) {
		t.Fatalf("nft outbound rule not scoped: %q", n0)
	}
	n1 := strings.Join(nft[1], " ")
	if !strings.Contains(n1, "oifname "+iface) || !strings.Contains(n1, "ip daddr "+subnet) ||
		!strings.Contains(n1, "ct state established,related") {
		t.Fatalf("nft reply rule not scoped/stateful: %q", n1)
	}

	// The legacy rules that get deleted are exactly the broad ones.
	legacy := legacyForwardRules(subnet)
	if len(legacy) != 2 {
		t.Fatalf("legacyForwardRules returned %d rules, want 2", len(legacy))
	}
	for _, rule := range legacy {
		s := strings.Join(rule, " ")
		if strings.Contains(s, "-i ") || strings.Contains(s, "-o ") || strings.Contains(s, "--ctstate") {
			t.Fatalf("legacy rule %q is already scoped; nothing to clean up", s)
		}
	}
}

// flakyTun returns a configurable number of read errors before it delivers
// packets like fakeTun.
type flakyTun struct {
	mu      sync.Mutex
	fails   int
	deliver chan []byte
}

func (f *flakyTun) Read(p []byte) (int, error) {
	f.mu.Lock()
	if f.fails > 0 {
		f.fails--
		f.mu.Unlock()
		return 0, errors.New("temporary read failure")
	}
	f.mu.Unlock()
	pkt, ok := <-f.deliver
	if !ok {
		return 0, io.EOF
	}
	return copy(p, pkt), nil
}

func (f *flakyTun) Write(p []byte) (int, error) { return len(p), nil }
func (f *flakyTun) Close() error                { return nil }

func newFlakyRawServer(t *testing.T, ft *flakyTun) *RawServer {
	t.Helper()
	return &RawServer{
		cfg:      Config{Interface: "upn-srv0", Subnet: "10.88.0.0/24", MTU: 1380, DNS: "1.1.1.1"},
		policy:   netpolicy.StrictPolicy(),
		tun:      ft,
		poolFrom: 0x0a580002,
		poolSize: 3,
		nextIP:   0x0a580002,
		clients:  make(map[[4]byte]*rawClient),
		reserved: make(map[[4]byte]bool),
	}
}

// L8: a transient read error must not kill the tunnel read loop.
func TestReadLoopSurvivesTransientErrors(t *testing.T) {
	ft := &flakyTun{fails: 2, deliver: make(chan []byte, 4)}
	srv := newFlakyRawServer(t, ft)
	go srv.readLoop()
	t.Cleanup(func() { close(ft.deliver) })

	ip, err := srv.Reserve()
	if err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	got := make(chan []byte, 1)
	detach := srv.AttachClientKeepLease(ip, func(p []byte) {
		select {
		case got <- append([]byte(nil), p...):
		default:
		}
	})
	defer detach()

	ft.deliver <- ipv4Packet([4]byte{1, 1, 1, 1}, ip)
	select {
	case p := <-got:
		if len(p) != 28 {
			t.Fatalf("delivered %d bytes, want 28", len(p))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("packet was not delivered after transient read errors; readLoop died")
	}
	if srv.dead.Load() {
		t.Fatal("readLoop marked the tunnel dead after transient errors")
	}
	if cs := srv.Counters(); cs.TunRead != 1 {
		t.Fatalf("TunRead = %d, want 1", cs.TunRead)
	}
}

// L8: persistent read failures stop the loop after rawReadMaxFailures, mark
// the tunnel dead and stop accepting clients.
func TestReadLoopGivesUpAfterPersistentErrors(t *testing.T) {
	ft := &flakyTun{fails: 1 << 30, deliver: make(chan []byte)}
	srv := newFlakyRawServer(t, ft)
	done := make(chan struct{})
	go func() {
		srv.readLoop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("readLoop did not give up on persistent read errors")
	}
	if !srv.dead.Load() {
		t.Fatal("dead flag not set after readLoop gave up")
	}
	if _, err := srv.Reserve(); err == nil {
		t.Fatal("Reserve succeeded after the tunnel was marked dead")
	}
}
