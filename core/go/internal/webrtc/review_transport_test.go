package webrtc

import (
	"context"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/transportiface"
)

const reviewToken = "review-m7-token-0123456789abcdef0123456789"

func transportEndpoint(l *Listener) transportiface.Endpoint {
	e := l.Endpoint()
	return transportiface.Endpoint{Address: e.Addr, Port: e.Port, Fingerprint: e.Fingerprint}
}

// TestTransportConnectClosesLoserSessions covers M7: when two staggered
// endpoint attempts both authenticate, the transport returns one session and
// closes the other, so the loser does not keep an ICE/DTLS session and a
// server lease alive.
func TestTransportConnectClosesLoserSessions(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": reviewToken})
	la := startListener(t, reg, func(c *ListenerConfig) { c.DataPlane = newFakeDataPlane() })
	lb := startListener(t, reg, func(c *ListenerConfig) { c.DataPlane = newFakeDataPlane() })
	tr := &Transport{EndpointStagger: time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	sess, err := tr.Connect(ctx, transportiface.SessionConfig{
		ClientID:  "alice",
		AuthToken: reviewToken,
		MTU:       1100,
		Endpoints: []transportiface.Endpoint{transportEndpoint(la), transportEndpoint(lb)},
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer sess.Close()
	deadline := time.Now().Add(10 * time.Second)
	for {
		n := len(la.Sessions()) + len(lb.Sessions())
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server sessions = %d (A %d, B %d), want exactly 1: the losing attempt was not closed", n, len(la.Sessions()), len(lb.Sessions()))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestTransportResumeIsSequential covers the other half of M7: the server
// rotates the resume token on the first claim, so with a resume token only one
// attempt may run at a time. The second endpoint must never be dialled while
// the first attempt is in flight, and the winner keeps the resumed lease.
func TestTransportResumeIsSequential(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": reviewToken})
	la := startListener(t, reg, func(c *ListenerConfig) { c.DataPlane = newFakeDataPlane() })
	lb := startListener(t, reg, func(c *ListenerConfig) { c.DataPlane = newFakeDataPlane() })

	first, err := dialClient(t, la, "alice", reviewToken, nil)
	if err != nil {
		t.Fatalf("first dial: %v", err)
	}
	info := first.Info()
	if info.ResumeToken == "" {
		t.Fatal("first session has no resume token")
	}
	_ = first.Close()

	tr := &Transport{EndpointStagger: time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	sess, err := tr.Connect(ctx, transportiface.SessionConfig{
		ClientID:    "alice",
		AuthToken:   reviewToken,
		MTU:         1100,
		ResumeToken: info.ResumeToken,
		Endpoints:   []transportiface.Endpoint{transportEndpoint(la), transportEndpoint(lb)},
	})
	if err != nil {
		t.Fatalf("resume Connect: %v", err)
	}
	defer sess.Close()
	got := sess.Info()
	if got.VPNIP != info.VPNIP {
		t.Fatalf("resume changed the lease: %s -> %s", info.VPNIP, got.VPNIP)
	}
	if got.ResumeToken == "" || got.ResumeToken == info.ResumeToken {
		t.Fatalf("resume token was not rotated: %q -> %q", info.ResumeToken, got.ResumeToken)
	}
	if n := len(lb.Sessions()); n != 0 {
		t.Fatalf("second endpoint was dialled during a resume (%d sessions); with a resume token the attempts must be sequential", n)
	}
}

// TestDrainAttemptsClosesSessions checks the drain helper directly: every
// successful result left in the channel is closed, errors are ignored.
func TestDrainAttemptsClosesSessions(t *testing.T) {
	results := make(chan dialAttemptResult, 3)
	results <- dialAttemptResult{idx: 1, err: context.Canceled}
	results <- dialAttemptResult{idx: 2}
	done := make(chan struct{})
	go func() {
		drainAttempts(results, 2)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("drainAttempts blocked on an empty result")
	}
	if len(results) != 0 {
		t.Fatalf("%d results left in the channel", len(results))
	}
}
