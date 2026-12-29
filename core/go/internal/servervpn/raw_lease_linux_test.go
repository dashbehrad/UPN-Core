//go:build linux

package servervpn

import (
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/netpolicy"
)

func newTestRawServer(t *testing.T, policy netpolicy.Policy) (*RawServer, *fakeTun) {
	t.Helper()
	ft := newFakeTun()
	srv := &RawServer{
		cfg:      Config{MTU: 1380, DNS: "1.1.1.1"},
		policy:   policy,
		tun:      ft,
		poolFrom: 0x0a580002,
		poolSize: 3,
		nextIP:   0x0a580002,
		clients:  make(map[[4]byte]*rawClient),
		reserved: make(map[[4]byte]bool),
	}
	go srv.readLoop()
	t.Cleanup(func() { close(ft.deliver) })
	return srv, ft
}

func waitCounter(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestAttachClientKeepLease: the WebRTC data-plane path. Detaching keeps the
// address reserved so a resumed session can attach to it again; only Release
// frees it.
func TestAttachClientKeepLease(t *testing.T) {
	allowAll, err := netpolicy.New(true, nil)
	if err != nil {
		t.Fatalf("netpolicy.New: %v", err)
	}
	srv, ft := newTestRawServer(t, allowAll)
	ip, err := srv.Reserve()
	if err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	if ip != [4]byte{10, 88, 0, 2} {
		t.Fatalf("lease = %v", ip)
	}
	delivered := make(chan []byte, 4)
	detach := srv.AttachClientKeepLease(ip, func(p []byte) {
		delivered <- append([]byte(nil), p...)
	})

	// TUN -> client: readLoop queues, the attach goroutine delivers.
	back := ipv4Packet([4]byte{1, 1, 1, 1}, ip)
	ft.deliver <- back
	select {
	case got := <-delivered:
		if len(got) != len(back) {
			t.Fatalf("delivered %d bytes, want %d", len(got), len(back))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("TUN packet was not delivered to the attached client")
	}
	waitCounter(t, "tun_read/tx_queued/tx_delivered", func() bool {
		c := srv.Counters()
		return c.TunRead == 1 && c.TxQueued == 1 && c.TxDelivered == 1
	})

	// client -> TUN: valid packet written, counted per hop.
	fwd := ipv4Packet(ip, [4]byte{8, 8, 8, 8})
	srv.InjectClientPacket(ip, fwd)
	select {
	case w := <-ft.written:
		if len(w) != len(fwd) {
			t.Fatalf("written %d bytes, want %d", len(w), len(fwd))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("client packet was not written to the TUN")
	}
	// Wrong source, garbage and a policy-denied destination: counted, not written.
	srv.InjectClientPacket(ip, ipv4Packet([4]byte{10, 88, 0, 99}, [4]byte{8, 8, 8, 8}))
	srv.InjectClientPacket(ip, []byte{1, 2, 3})
	srv.policy = netpolicy.StrictPolicy()
	srv.InjectClientPacket(ip, ipv4Packet(ip, [4]byte{192, 0, 2, 1}))
	select {
	case w := <-ft.written:
		t.Fatalf("a rejected packet reached the TUN: %x", w)
	case <-time.After(100 * time.Millisecond):
	}
	waitCounter(t, "rx counters", func() bool {
		c := srv.Counters()
		return c.RxFrames == 4 && c.RxInvalid == 1 && c.RxSrcMismatch == 1 && c.RxPolicyDeny == 1 && c.TunWritten == 1 && c.TunWriteErr == 0
	})
	if c := srv.Counters(); c.RxBytes == 0 {
		t.Fatalf("rx bytes not counted: %+v", c)
	}

	// Detach keeps the lease: no client attached, address still reserved.
	detach()
	srv.mu.Lock()
	_, stillReserved := srv.reserved[ip]
	_, stillAttached := srv.clients[ip]
	srv.mu.Unlock()
	if stillAttached || !stillReserved {
		t.Fatalf("after detach: attached=%v reserved=%v, want attached=false reserved=true", stillAttached, stillReserved)
	}
	ft.deliver <- back
	waitCounter(t, "route_no_client", func() bool { return srv.Counters().RouteNoClient == 1 })
	srv.InjectClientPacket(ip, fwd)
	waitCounter(t, "rx_no_client", func() bool { return srv.Counters().RxNoClient == 1 })

	// The same lease can be attached again (resume).
	delivered2 := make(chan []byte, 1)
	detach2 := srv.AttachClientKeepLease(ip, func(p []byte) {
		select {
		case delivered2 <- p:
		default:
		}
	})
	ft.deliver <- back
	select {
	case <-delivered2:
	case <-time.After(3 * time.Second):
		t.Fatal("re-attached lease did not receive TUN packets")
	}
	srv.InjectClientPacket(ip, fwd)
	select {
	case <-ft.written:
	case <-time.After(3 * time.Second):
		t.Fatal("re-attached lease could not inject")
	}
	detach2()
	srv.Release(ip)
	srv.mu.Lock()
	_, reservedAfter := srv.reserved[ip]
	srv.mu.Unlock()
	if reservedAfter {
		t.Fatal("Release did not free the lease")
	}
	// AttachClient (the legacy path) still releases on detach.
	ip2, _ := srv.Reserve()
	srv.AttachClient(ip2, func([]byte) {})()
	srv.mu.Lock()
	_, reserved2 := srv.reserved[ip2]
	srv.mu.Unlock()
	if reserved2 {
		t.Fatal("AttachClient detach no longer releases the lease")
	}
}

// TestTxQueueDropped: a full client channel drops the packet and counts it.
func TestTxQueueDropped(t *testing.T) {
	srv, ft := newTestRawServer(t, netpolicy.StrictPolicy())
	ip := [4]byte{10, 88, 0, 2}
	c := &rawClient{send: make(chan []byte, 1), done: make(chan struct{})}
	c.send <- []byte{0} // full
	srv.mu.Lock()
	srv.clients[ip] = c
	srv.mu.Unlock()
	ft.deliver <- ipv4Packet([4]byte{1, 1, 1, 1}, ip)
	waitCounter(t, "tx_queue_dropped", func() bool {
		cs := srv.Counters()
		return cs.TxQueueDropped == 1 && cs.TxQueued == 0
	})
}
