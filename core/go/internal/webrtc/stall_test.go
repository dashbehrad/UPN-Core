package webrtc

import (
	"bytes"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/netem"
)

// These tests put the userspace impairment proxy (internal/netem) in front of
// the listener and freeze it, so every datagram in both directions is dropped
// the way it is when the network under a session disappears. They check the
// plan's network-change rules:
//
//   - a freeze shorter than the ICE disconnect timeout is survived: the
//     session is not torn down and keeps forwarding;
//   - a freeze longer than it makes the client mark the session dead
//     (Done closes) once the disconnect timeout elapses;
//   - a redial with the resume token inside the server's grace keeps the same
//     lease;
//   - a redial after the grace has expired gets a fresh lease.
//
// The fast tests shorten the ICE timeouts; TestStallDefaultTimeouts runs the
// real 25 s / 30 s defaults and is enabled with UPN_WEBRTC_STALL=1.

func startStallProxy(t *testing.T, l *Listener) *netem.Proxy {
	t.Helper()
	ep := l.Endpoint()
	p, err := netem.Start(netem.Config{
		Listen: "127.0.0.1:0",
		Target: net.JoinHostPort(ep.Addr, strconv.Itoa(ep.Port)),
	})
	if err != nil {
		t.Fatalf("netem.Start: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func proxyEndpoint(l *Listener, p *netem.Proxy) Endpoint {
	return Endpoint{Addr: "127.0.0.1", Port: p.Port(), Fingerprint: l.Endpoint().Fingerprint}
}

func dialThroughProxy(t *testing.T, l *Listener, p *netem.Proxy, clientID, token string, tweak func(*DialConfig)) (*Session, error) {
	t.Helper()
	return dialClient(t, l, clientID, token, func(c *DialConfig) {
		c.Endpoint = proxyEndpoint(l, p)
		if tweak != nil {
			tweak(c)
		}
	})
}

func assertAlive(t *testing.T, s *Session, d time.Duration) {
	t.Helper()
	select {
	case <-s.Done():
		t.Fatalf("session marked dead within %v", d)
	case <-time.After(d):
	}
}

func timeToDone(t *testing.T, s *Session, max time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	select {
	case <-s.Done():
		return time.Since(start)
	case <-time.After(max):
		t.Fatalf("session not marked dead within %v", max)
		return 0
	}
}

// deliverUntil delivers pkt to the lease through the fake data plane until the
// session's OnTun sees it, and returns the packet.
func deliverUntil(t *testing.T, dp *fakeDataPlane, s *Session, lease [4]byte, pkt []byte, max time.Duration) []byte {
	t.Helper()
	gotCh := make(chan []byte, 8)
	s.OnTun(func(p []byte) {
		select {
		case gotCh <- append([]byte(nil), p...):
		default:
		}
	})
	deadline := time.Now().Add(max)
	for time.Now().Before(deadline) {
		if !dp.deliver(lease, pkt) {
			t.Fatalf("lease %s not attached", FormatIPv4(lease))
		}
		select {
		case got := <-gotCh:
			return got
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Fatalf("no packet delivered to the session within %v", max)
	return nil
}

var stallFastTimeouts = Timeouts{
	Keepalive:    150 * time.Millisecond,
	Disconnected: 1 * time.Second,
	Failed:       1500 * time.Millisecond,
}

func TestStallShortFreezeRecovers(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	dp := newFakeDataPlane()
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.DataPlane = dp
		c.Timeouts = stallFastTimeouts
		c.ResumeGrace = 5 * time.Second
	})
	proxy := startStallProxy(t, l)
	sess, err := dialThroughProxy(t, l, proxy, "alice", testToken, func(c *DialConfig) {
		c.Timeouts = stallFastTimeouts
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer sess.Close()
	lease := mustIPv4(t, sess.Auth.VPNIP)

	// A freeze well below the 1 s disconnect timeout must not kill the
	// session.
	proxy.SetFrozen(true)
	assertAlive(t, sess, 400*time.Millisecond)
	proxy.SetFrozen(false)
	assertAlive(t, sess, 300*time.Millisecond)

	// Data still flows after the link comes back.
	back := ipv4Packet([4]byte{1, 1, 1, 1}, lease, 17, []byte("after-short-freeze"))
	if got := deliverUntil(t, dp, sess, lease, back, 5*time.Second); !bytes.Equal(got, back) {
		t.Fatalf("client got %x", got)
	}
	lc := l.Counters()
	if lc.ResumeHits != 0 || lc.ResumeMisses != 0 || lc.ResumeExpired != 0 {
		t.Fatalf("short freeze caused resume activity: %+v", lc)
	}
	if st := proxy.Stats(); st.FrozenUp == 0 || st.FrozenDown == 0 {
		t.Fatalf("freeze was not exercised: %+v", st)
	}
	t.Logf("short freeze: session survived; proxy dropped up=%d down=%d while frozen",
		proxy.Stats().FrozenUp, proxy.Stats().FrozenDown)
}

func TestStallLongFreezeResumeSameLease(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	dp := newFakeDataPlane()
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.DataPlane = dp
		c.Timeouts = stallFastTimeouts
		c.ResumeGrace = 10 * time.Second
	})
	proxy := startStallProxy(t, l)
	sess1, err := dialThroughProxy(t, l, proxy, "alice", testToken, func(c *DialConfig) {
		c.Timeouts = stallFastTimeouts
	})
	if err != nil {
		t.Fatalf("Dial 1: %v", err)
	}
	lease := mustIPv4(t, sess1.Auth.VPNIP)
	token := sess1.Auth.SessionToken

	// Freeze for longer than both the disconnect (1 s) and the server's fail
	// (1.5 s) timeouts. The client must mark the session dead at about its
	// disconnect timeout, not wait for the server.
	proxy.SetFrozen(true)
	dead := timeToDone(t, sess1, 5*time.Second)
	if dead < 500*time.Millisecond || dead > 3*time.Second {
		t.Fatalf("Done after %v, want about the 1 s disconnect timeout", dead)
	}
	t.Logf("long freeze: client marked the session dead %v after the freeze (disconnect timeout 1s)", dead.Round(time.Millisecond))
	_ = sess1.Close()

	// Bring the link back and redial at once, as the controller does when Done
	// fires. The server session is still fresh from the client's point of view
	// (it closes at its own disconnect timeout), so this exercises the
	// same-address case: the redial arrives from the same proxy source
	// address the old session was using.
	proxy.SetFrozen(false)
	if _, rel, _, _ := dp.counts(); rel != 0 {
		t.Fatalf("lease released before the grace: release=%d", rel)
	}
	// Redial with the resume token on the other credential slot, inside the
	// 10 s grace: same lease, fresh token, counted as a hit.
	sess2, err := dialThroughProxy(t, l, proxy, "alice", testToken, func(c *DialConfig) {
		c.Timeouts = stallFastTimeouts
		c.ResumeToken = token
		c.Slot = 1
	})
	if err != nil {
		t.Fatalf("Dial 2 (resume): %v", err)
	}
	defer sess2.Close()
	if sess2.Auth.VPNIP != FormatIPv4(lease) {
		t.Fatalf("resumed vpn_ip = %q, want %q", sess2.Auth.VPNIP, FormatIPv4(lease))
	}
	if sess2.Auth.SessionToken == token {
		t.Fatal("resume token was not rotated")
	}
	lc := l.Counters()
	if lc.ResumeHits != 1 || lc.ResumeMisses != 0 || lc.ResumeExpired != 0 {
		t.Fatalf("listener counters after resume: %+v", lc)
	}
	if res, _, _, _ := dp.counts(); res != 1 {
		t.Fatalf("reserve calls = %d, want 1", res)
	}
	back := ipv4Packet([4]byte{1, 1, 1, 1}, lease, 17, []byte("after-resume"))
	if got := deliverUntil(t, dp, sess2, lease, back, 5*time.Second); !bytes.Equal(got, back) {
		t.Fatalf("client got %x", got)
	}
}

func TestStallResumeAfterGraceExpiryNewLease(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken, "bob": testToken})
	dp := newFakeDataPlane()
	const grace = 1500 * time.Millisecond
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.DataPlane = dp
		c.Timeouts = stallFastTimeouts
		c.ResumeGrace = grace
	})
	proxy := startStallProxy(t, l)
	sess1, err := dialThroughProxy(t, l, proxy, "alice", testToken, func(c *DialConfig) {
		c.Timeouts = stallFastTimeouts
	})
	if err != nil {
		t.Fatalf("Dial 1: %v", err)
	}
	lease := mustIPv4(t, sess1.Auth.VPNIP)
	token := sess1.Auth.SessionToken

	// Stay frozen long enough for the server's fail timeout (1.5 s) plus the
	// grace (1.5 s) to run out.
	proxy.SetFrozen(true)
	_ = timeToDone(t, sess1, 5*time.Second)
	_ = sess1.Close()
	waitFor(t, 5*time.Second, "grace expired and lease released", func() bool {
		_, rel, _, _ := dp.counts()
		return l.Counters().ResumeExpired >= 1 && rel >= 1
	})
	proxy.SetFrozen(false)

	// Bob takes the freed address, so a new allocation for Alice must differ.
	bob, err := dialThroughProxy(t, l, proxy, "bob", testToken, func(c *DialConfig) {
		c.Timeouts = stallFastTimeouts
	})
	if err != nil {
		t.Fatalf("Dial bob: %v", err)
	}
	defer bob.Close()
	if bobLease := mustIPv4(t, bob.Auth.VPNIP); bobLease != lease {
		t.Fatalf("bob lease = %s, want the freed %s", FormatIPv4(bobLease), FormatIPv4(lease))
	}

	// Alice comes back with the old token after the grace: fresh lease, and
	// the miss is counted.
	// Bob is still live on the first proxy and the proxy serves one
	// client at a time, so Alice dials through a second proxy in front of
	// the same listener (a new source address, as a network change gives).
	proxy2 := startStallProxy(t, l)
	alice2, err := dialThroughProxy(t, l, proxy2, "alice", testToken, func(c *DialConfig) {
		c.Timeouts = stallFastTimeouts
		c.ResumeToken = token
		c.Slot = 1
	})
	if err != nil {
		t.Fatalf("Dial alice after grace: %v", err)
	}
	defer alice2.Close()
	if alice2.Auth.VPNIP == FormatIPv4(lease) {
		t.Fatalf("alice got the old lease %s after the grace expired", alice2.Auth.VPNIP)
	}
	lc := l.Counters()
	if lc.ResumeMisses != 1 || lc.ResumeExpired != 1 || lc.ResumeHits != 0 {
		t.Fatalf("listener counters after late resume: %+v", lc)
	}
	newLease := mustIPv4(t, alice2.Auth.VPNIP)
	back := ipv4Packet([4]byte{1, 1, 1, 1}, newLease, 17, []byte("new-lease"))
	if got := deliverUntil(t, dp, alice2, newLease, back, 5*time.Second); !bytes.Equal(got, back) {
		t.Fatalf("client got %x", got)
	}
}

// TestStallDefaultTimeouts runs a real stall against the production ICE
// timeouts (25 s disconnect, 30 s fail) and the default 30 s resume grace.
// It takes about 30 s and is enabled with UPN_WEBRTC_STALL=1.
func TestStallDefaultTimeouts(t *testing.T) {
	if os.Getenv("UPN_WEBRTC_STALL") != "1" {
		t.Skip("set UPN_WEBRTC_STALL=1 to run the default-timeout stall (~30 s)")
	}
	reg := newRegistry(t, map[string]string{"alice": testToken})
	dp := newFakeDataPlane()
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.DataPlane = dp
		// Timeouts and ResumeGrace left at their defaults (25 s / 30 s / 30 s).
	})
	proxy := startStallProxy(t, l)
	sess1, err := dialThroughProxy(t, l, proxy, "alice", testToken, nil)
	if err != nil {
		t.Fatalf("Dial 1: %v", err)
	}
	lease := mustIPv4(t, sess1.Auth.VPNIP)
	token := sess1.Auth.SessionToken

	proxy.SetFrozen(true)
	freezeStart := time.Now()
	dead := timeToDone(t, sess1, 45*time.Second)
	t.Logf("default timeouts: client marked the session dead %v after the freeze (ICE Disconnected = 25s)", dead.Round(time.Millisecond))
	if dead < 20*time.Second || dead > 32*time.Second {
		t.Fatalf("Done after %v, want about 25 s", dead)
	}
	_ = sess1.Close()
	proxy.SetFrozen(false)

	// The controller redials right away with the resume token on the next
	// slot. The server has not yet reached its 30 s fail timeout, so this is a
	// live handover: same lease, new session, within the grace.
	resumeStart := time.Now()
	sess2, err := dialThroughProxy(t, l, proxy, "alice", testToken, func(c *DialConfig) {
		c.ResumeToken = token
		c.Slot = 1
	})
	if err != nil {
		t.Fatalf("Dial 2 (resume): %v", err)
	}
	defer sess2.Close()
	resumeTime := time.Since(resumeStart)
	if sess2.Auth.VPNIP != FormatIPv4(lease) {
		t.Fatalf("resumed vpn_ip = %q, want %q", sess2.Auth.VPNIP, FormatIPv4(lease))
	}
	lc := l.Counters()
	if lc.ResumeHits != 1 || lc.ResumeMisses != 0 || lc.ResumeExpired != 0 {
		t.Fatalf("listener counters after resume: %+v", lc)
	}
	if res, _, _, _ := dp.counts(); res != 1 {
		t.Fatalf("reserve calls = %d, want 1", res)
	}
	back := ipv4Packet([4]byte{1, 1, 1, 1}, lease, 17, []byte("after-resume"))
	if got := deliverUntil(t, dp, sess2, lease, back, 5*time.Second); !bytes.Equal(got, back) {
		t.Fatalf("client got %x", got)
	}
	t.Logf("default timeouts: redial with the resume token kept lease %s; dial took %v; total time from freeze to resumed lease %v",
		FormatIPv4(lease), resumeTime.Round(time.Millisecond), time.Since(freezeStart).Round(time.Millisecond))
}
