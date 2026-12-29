package webrtc

import (
	"os"
	"testing"
	"time"
)

// TestResumeGraceExpiryAllocatesNewLease walks the resume state machine from a
// closed session through the grace expiry: the lease is held during the grace,
// released when the grace runs out, taken by another client, and the original
// client's late resume with the expired token is counted as a miss and gets a
// new address.
func TestResumeGraceExpiryAllocatesNewLease(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken, "bob": testToken})
	dp := newFakeDataPlane()
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.DataPlane = dp
		c.ResumeGrace = 300 * time.Millisecond
	})
	sess1, err := dialClient(t, l, "alice", testToken, nil)
	if err != nil {
		t.Fatalf("Dial alice 1: %v", err)
	}
	lease1 := mustIPv4(t, sess1.Auth.VPNIP)
	token1 := sess1.Auth.SessionToken
	if token1 == "" {
		t.Fatal("no session_token in AUTH_OK")
	}
	waitFor(t, 5*time.Second, "attached", func() bool { return dp.isAttached(lease1) })

	// Close: detached at once, lease held for the grace.
	_ = sess1.Close()
	waitFor(t, 5*time.Second, "detached", func() bool { return !dp.isAttached(lease1) })
	if !dp.isReserved(lease1) {
		t.Fatal("lease was not held during the grace")
	}
	if lc := l.Counters(); lc.ResumeExpired != 0 {
		t.Fatalf("ResumeExpired = %d while the grace is still running", lc.ResumeExpired)
	}

	// Grace runs out: the lease is released through the data plane and counted.
	waitFor(t, 5*time.Second, "grace expiry", func() bool { return l.Counters().ResumeExpired == 1 })
	if dp.isReserved(lease1) {
		t.Fatal("lease still reserved after the grace expired")
	}
	if _, rel, _, _ := dp.counts(); rel != 1 {
		t.Fatalf("release calls = %d after the grace, want 1", rel)
	}

	// Another client takes the freed address (the fake pool hands out the
	// lowest free address, so bob gets alice's old lease).
	sessBob, err := dialClient(t, l, "bob", testToken, func(c *DialConfig) { c.Slot = 1 })
	if err != nil {
		t.Fatalf("Dial bob: %v", err)
	}
	defer sessBob.Close()
	if got := mustIPv4(t, sessBob.Auth.VPNIP); got != lease1 {
		t.Fatalf("bob lease = %s, want the freed %s", FormatIPv4(got), FormatIPv4(lease1))
	}

	// Alice comes back with the expired token: a miss, a fresh reservation, and
	// because bob now holds her old address, a different one.
	sess2, err := dialClient(t, l, "alice", testToken, func(c *DialConfig) { c.ResumeToken = token1; c.Slot = 2 })
	if err != nil {
		t.Fatalf("Dial alice 2: %v", err)
	}
	defer sess2.Close()
	lease2 := mustIPv4(t, sess2.Auth.VPNIP)
	if lease2 == lease1 {
		t.Fatalf("late resume kept lease %s after the grace expired", FormatIPv4(lease1))
	}
	if sess2.Auth.SessionToken == "" || sess2.Auth.SessionToken == token1 {
		t.Fatal("new session did not get a fresh token")
	}
	if res, _, _, _ := dp.counts(); res != 3 {
		t.Fatalf("reserve calls = %d, want 3 (alice, bob, alice again)", res)
	}
	lc := l.Counters()
	if lc.ResumeHits != 0 || lc.ResumeMisses != 1 || lc.ResumeExpired != 1 {
		t.Fatalf("counters = hits %d misses %d expired %d, want 0/1/1", lc.ResumeHits, lc.ResumeMisses, lc.ResumeExpired)
	}
	waitFor(t, 5*time.Second, "new lease attached", func() bool { return dp.isAttached(lease2) })
}

// TestResumeDefaultGrace30s is the real-time check with the production
// default: a session that comes back 2 s after its session closed keeps its
// lease; one that comes back after the 30 s grace has run out is a miss and
// gets a new lease. It takes ~35 s, so it only runs when
// UPN_WEBRTC_RESUME_30S=1.
func TestResumeDefaultGrace30s(t *testing.T) {
	if os.Getenv("UPN_WEBRTC_RESUME_30S") == "" {
		t.Skip("UPN_WEBRTC_RESUME_30S not set; skipping the real 30 s grace test")
	}
	reg := newRegistry(t, map[string]string{"alice": testToken, "bob": testToken})
	dp := newFakeDataPlane()
	// ResumeGrace 0 means the production default (defaultResumeGrace = 30 s).
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.DataPlane = dp
	})
	sess1, err := dialClient(t, l, "alice", testToken, nil)
	if err != nil {
		t.Fatalf("Dial alice 1: %v", err)
	}
	lease1 := mustIPv4(t, sess1.Auth.VPNIP)
	token1 := sess1.Auth.SessionToken
	waitFor(t, 5*time.Second, "attached", func() bool { return dp.isAttached(lease1) })

	// Resume within the grace: 2 s after the session closed.
	closedAt := time.Now()
	_ = sess1.Close()
	waitFor(t, 5*time.Second, "detached", func() bool { return !dp.isAttached(lease1) })
	time.Sleep(2 * time.Second)
	t0 := time.Now()
	sess2, err := dialClient(t, l, "alice", testToken, func(c *DialConfig) { c.ResumeToken = token1; c.Slot = 1 })
	if err != nil {
		t.Fatalf("Dial alice 2 (resume within 30 s): %v", err)
	}
	resumeDial := time.Since(t0)
	if got := mustIPv4(t, sess2.Auth.VPNIP); got != lease1 {
		t.Fatalf("resume %v after close got %s, want the same lease %s", time.Since(closedAt), FormatIPv4(got), FormatIPv4(lease1))
	}
	token2 := sess2.Auth.SessionToken
	if token2 == "" || token2 == token1 {
		t.Fatal("resumed session did not rotate the token")
	}
	t.Logf("resume within grace: %.2f s after close, same lease %s, new token, dial took %v", time.Since(closedAt).Seconds(), FormatIPv4(lease1), resumeDial)

	// Let the resumed session close and the 30 s grace run out.
	close2 := time.Now()
	_ = sess2.Close()
	waitFor(t, 5*time.Second, "detached again", func() bool { return !dp.isAttached(lease1) })
	waitFor(t, 40*time.Second, "30 s grace expiry", func() bool { return l.Counters().ResumeExpired == 1 })
	expiredAfter := time.Since(close2)
	t.Logf("grace expired %.2f s after the resumed session closed", expiredAfter.Seconds())
	if expiredAfter < 29*time.Second {
		t.Fatalf("grace expired after %.2f s, want ~30 s", expiredAfter.Seconds())
	}
	if dp.isReserved(lease1) {
		t.Fatal("lease still reserved after the 30 s grace")
	}

	// Bob takes the freed address; alice's late resume is a miss and gets a
	// different lease.
	sessBob, err := dialClient(t, l, "bob", testToken, func(c *DialConfig) { c.Slot = 2 })
	if err != nil {
		t.Fatalf("Dial bob: %v", err)
	}
	defer sessBob.Close()
	if got := mustIPv4(t, sessBob.Auth.VPNIP); got != lease1 {
		t.Fatalf("bob lease = %s, want the freed %s", FormatIPv4(got), FormatIPv4(lease1))
	}
	t1 := time.Now()
	sess3, err := dialClient(t, l, "alice", testToken, func(c *DialConfig) { c.ResumeToken = token2; c.Slot = 3 })
	if err != nil {
		t.Fatalf("Dial alice 3 (after 30 s): %v", err)
	}
	defer sess3.Close()
	lease3 := mustIPv4(t, sess3.Auth.VPNIP)
	if lease3 == lease1 {
		t.Fatalf("resume %.2f s after close kept lease %s after the 30 s grace", time.Since(close2).Seconds(), FormatIPv4(lease1))
	}
	t.Logf("resume after 30 s: %.2f s after close, new lease %s (was %s), dial took %v", time.Since(close2).Seconds(), FormatIPv4(lease3), FormatIPv4(lease1), time.Since(t1))
	lc := l.Counters()
	if lc.ResumeHits != 1 || lc.ResumeMisses != 1 || lc.ResumeExpired != 1 {
		t.Fatalf("counters = hits %d misses %d expired %d, want 1/1/1", lc.ResumeHits, lc.ResumeMisses, lc.ResumeExpired)
	}
}
