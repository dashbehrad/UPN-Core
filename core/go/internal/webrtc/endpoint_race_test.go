package webrtc

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/transportiface"
)

// blackholeUDP binds a UDP4 socket that reads and discards every datagram and
// counts them: a filtered port (packets silently dropped, no ICMP error), the
// case a firewall rule that drops UDP 3478 produces. A closed port would send
// ICMP port unreachable and fail fast instead.
func blackholeUDP(t *testing.T) (port int, hits *atomic.Int64) {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("blackhole socket: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	hits = &atomic.Int64{}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n > 0 {
				hits.Add(1)
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port, hits
}

func endpointOf(l *Listener) transportiface.Endpoint {
	ep := l.Endpoint()
	return transportiface.Endpoint{Address: ep.Addr, Port: ep.Port, Fingerprint: ep.Fingerprint}
}

// A profile carries the primary port (3478) and an alternate (8443). The
// network filters the primary: STUN goes out and nothing comes back. The
// transport must not sit on the dead port for a full AuthTimeout: the
// alternate starts EndpointStagger later, authenticates, and wins. The first
// attempt is cancelled and the session reports the alternate endpoint and the
// credential slot that attempt used.
func TestConnectFailsOverFromFilteredPort(t *testing.T) {
	l, _ := testListenerWithDataPlane(t, nil)
	filteredPort, hits := blackholeUDP(t)

	tr := &Transport{
		Dial:            DialConfig{IncludeLoopback: true},
		EndpointStagger: 250 * time.Millisecond,
		AttemptTimeout:  20 * time.Second,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	ts, err := tr.Connect(ctx, transportiface.SessionConfig{
		Endpoints: []transportiface.Endpoint{
			{Address: "127.0.0.1", Port: filteredPort, Fingerprint: l.Endpoint().Fingerprint},
			endpointOf(l),
		},
		ClientID:    "alice",
		AuthToken:   testToken,
		MTU:         1100,
		AuthTimeout: 8 * time.Second,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Connect via alternate endpoint: %v", err)
	}
	defer ts.Close()
	info := ts.Info()
	if !strings.HasSuffix(info.Endpoint, ":"+itoa(l.Endpoint().Port)) {
		t.Fatalf("session endpoint = %q, want the alternate %s", info.Endpoint, l.Endpoint().Addr+":"+itoa(l.Endpoint().Port))
	}
	if info.Slot != 1 {
		t.Fatalf("session slot = %d, want 1 (the alternate attempt's slot)", info.Slot)
	}
	if hits.Load() == 0 {
		t.Fatal("the filtered primary endpoint never received a STUN packet: failover did not start on the primary")
	}
	if elapsed > 5*time.Second {
		t.Fatalf("failover took %s, want the alternate to come up right after the %s stagger", elapsed, 250*time.Millisecond)
	}
	t.Logf("filtered primary %d -> alternate %d: connected in %s, slot %d, primary saw %d STUN packets",
		filteredPort, l.Endpoint().Port, elapsed, info.Slot, hits.Load())
	if rtt, err := ts.Ping(ctx); err != nil {
		t.Fatalf("Ping over the failover session: %v", err)
	} else {
		t.Logf("ctrl ping over the failover session: %s", rtt)
	}
}

// With two reachable endpoints the first one must win and the second one must
// never be tried (no extra session, no extra credential slot used).
func TestConnectPrefersFirstEndpoint(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	l1 := startListener(t, reg, nil)
	l2 := startListener(t, reg, nil)

	tr := &Transport{
		Dial:            DialConfig{IncludeLoopback: true},
		EndpointStagger: 700 * time.Millisecond,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	ts, err := tr.Connect(ctx, transportiface.SessionConfig{
		Endpoints:   []transportiface.Endpoint{endpointOf(l1), endpointOf(l2)},
		ClientID:    "alice",
		AuthToken:   testToken,
		MTU:         1100,
		AuthTimeout: 8 * time.Second,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer ts.Close()
	info := ts.Info()
	if !strings.HasSuffix(info.Endpoint, ":"+itoa(l1.Endpoint().Port)) {
		t.Fatalf("session endpoint = %q, want the first endpoint", info.Endpoint)
	}
	if info.Slot != 0 {
		t.Fatalf("session slot = %d, want 0", info.Slot)
	}
	if elapsed >= 700*time.Millisecond {
		t.Fatalf("connected in %s: the first endpoint should have won before the stagger fired", elapsed)
	}
	// Give a wrongly started second attempt time to show up on l2.
	time.Sleep(300 * time.Millisecond)
	if n := l2.Counters().SessionsCreated; n != 0 {
		t.Fatalf("second endpoint created %d session(s), want 0", n)
	}
	t.Logf("first endpoint won in %s (stagger 700 ms); second endpoint sessions=%d", elapsed, l2.Counters().SessionsCreated)
}

// Two filtered endpoints: both attempts fail and Connect returns the combined
// error once every attempt has timed out, without waiting for more than one
// attempt window.
func TestConnectAllEndpointsFilteredFails(t *testing.T) {
	p1, _ := blackholeUDP(t)
	p2, _ := blackholeUDP(t)
	tr := &Transport{
		Dial:            DialConfig{IncludeLoopback: true},
		EndpointStagger: 100 * time.Millisecond,
		AttemptTimeout:  1500 * time.Millisecond,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	_, err := tr.Connect(ctx, transportiface.SessionConfig{
		Endpoints: []transportiface.Endpoint{
			{Address: "127.0.0.1", Port: p1, Fingerprint: "sha-256 " + strings.Repeat("00:", 31) + "00"},
			{Address: "127.0.0.1", Port: p2, Fingerprint: "sha-256 " + strings.Repeat("00:", 31) + "00"},
		},
		ClientID:    "alice",
		AuthToken:   testToken,
		MTU:         1100,
		AuthTimeout: 800 * time.Millisecond,
	})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("Connect to two filtered endpoints succeeded")
	}
	if !strings.Contains(err.Error(), "all 2 endpoint(s) failed") {
		t.Fatalf("error = %v, want the all-endpoints-failed wrapper", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("Connect took %s with a 1.5 s attempt timeout; attempts are not running concurrently", elapsed)
	}
	t.Logf("two filtered endpoints: %v after %s", err, elapsed)
}

// Cancelling the context stops every in-flight attempt.
func TestConnectCancelStopsAttempts(t *testing.T) {
	p1, _ := blackholeUDP(t)
	tr := &Transport{
		Dial:            DialConfig{IncludeLoopback: true},
		EndpointStagger: 100 * time.Millisecond,
		AttemptTimeout:  30 * time.Second,
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(400 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, err := tr.Connect(ctx, transportiface.SessionConfig{
		Endpoints:   []transportiface.Endpoint{{Address: "127.0.0.1", Port: p1, Fingerprint: "sha-256 " + strings.Repeat("00:", 31) + "00"}},
		ClientID:    "alice",
		AuthToken:   testToken,
		MTU:         1100,
		AuthTimeout: 20 * time.Second,
	})
	if err == nil {
		t.Fatal("Connect succeeded")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("Connect took %s after cancel", elapsed)
	}
	if !strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("error = %v, want context canceled", err)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
