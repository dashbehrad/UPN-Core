package webrtc

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/stun/v4"
	pion "github.com/pion/webrtc/v4"
)

// gatewayDataPlane is a fakeDataPlane that also advertises a gateway (the
// optional gatewayProvider interface implemented by servervpn.RawServer).
type gatewayDataPlane struct {
	*fakeDataPlane
	gw string
}

func (d *gatewayDataPlane) Gateway() string { return d.gw }

// stunBinding builds a STUN binding request for alice's credentials. When pwd
// is non-empty the message carries a short-term MESSAGE-INTEGRITY.
func stunBinding(t *testing.T, creds Creds, pwd string) []byte {
	t.Helper()
	msg, err := stun.Build(stun.TransactionID, stun.BindingRequest,
		stun.NewUsername(creds.ServerUfrag+":"+creds.ClientUfrag))
	if err != nil {
		t.Fatalf("stun.Build: %v", err)
	}
	if pwd != "" {
		if err := stun.NewShortTermIntegrity(pwd).AddTo(msg); err != nil {
			t.Fatalf("AddTo(integrity): %v", err)
		}
	}
	return msg.Raw
}

// M1: a STUN request for a known ufrag without a valid MESSAGE-INTEGRITY must
// not create a session, and retransmissions of a valid request must not
// consume the per-address budget.
func TestStunIntegrityRequiredAndRetransmitsFree(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	dp := newFakeDataPlane()
	var allowCalls atomic.Int32
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.DataPlane = dp
		c.ResumeGrace = -1
		c.AllowSession = func(netip.AddrPort) bool {
			allowCalls.Add(1)
			return true
		}
	})
	creds := DeriveCredentials("alice", CredentialKey(testToken), WindowFor(time.Now()))
	conn, err := net.DialUDP("udp4", nil, l.Addr())
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer conn.Close()

	// No integrity at all, then a wrong password: both rejected, counted,
	// and no session appears.
	for _, raw := range [][]byte{stunBinding(t, creds, ""), stunBinding(t, creds, "wrong-password")} {
		if _, err := conn.Write(raw); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	waitFor(t, 3*time.Second, "bad integrity counted", func() bool {
		return l.Counters().StunBadIntegrity >= 2
	})
	time.Sleep(100 * time.Millisecond)
	c := l.Counters()
	if c.SessionsCreated != 0 || len(l.Sessions()) != 0 {
		t.Fatalf("bad-integrity STUN created a session: %+v", c)
	}
	if allowCalls.Load() != 0 {
		t.Fatalf("bad-integrity STUN consulted AllowSession %d times", allowCalls.Load())
	}
	if got := c.RejectedByCode["stun_integrity"]; got != 2 {
		t.Fatalf("RejectedByCode[stun_integrity] = %d, want 2", got)
	}

	// The same request with the right password creates the session, and
	// sending it three times back to back only consumes one AllowSession
	// call: retransmissions are not new sessions.
	good := stunBinding(t, creds, creds.ServerPwd)
	for i := 0; i < 3; i++ {
		if _, err := conn.Write(good); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	waitFor(t, 5*time.Second, "session created from valid STUN", func() bool {
		return l.Counters().SessionsCreated == 1 && len(l.Sessions()) == 1
	})
	time.Sleep(150 * time.Millisecond)
	if got := l.Counters().SessionsCreated; got != 1 {
		t.Fatalf("SessionsCreated = %d, want 1", got)
	}
	if got := allowCalls.Load(); got != 1 {
		t.Fatalf("AllowSession called %d times for 3 retransmissions, want 1", got)
	}
}

// H2: the first ctrl and the first tun channel are bound to the session; any
// later channel with the same label is refused.
func TestServerClaimsSingleCtrlAndTun(t *testing.T) {
	s := &ServerSession{}
	c1, c2 := &pion.DataChannel{}, &pion.DataChannel{}
	if !s.claimCtrl(c1) {
		t.Fatal("first ctrl channel refused")
	}
	if s.claimCtrl(c2) {
		t.Fatal("second ctrl channel accepted")
	}
	if s.ctrl != c1 {
		t.Fatal("ctrl channel was replaced by a duplicate")
	}
	t1, t2 := &pion.DataChannel{}, &pion.DataChannel{}
	if !s.claimTun(t1) {
		t.Fatal("first tun channel refused")
	}
	if s.claimTun(t2) {
		t.Fatal("second tun channel accepted")
	}
	if s.tun != t1 {
		t.Fatal("tun channel was replaced by a duplicate")
	}
}

// H3: one client id cannot hold more than the per-client cap of sessions; its
// oldest session is evicted (and its lease released at once) to make room.
func TestPerClientSessionCap(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	dp := newFakeDataPlane()
	shared := NewSharedState(2)
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.DataPlane = dp
		c.ResumeGrace = -1
		c.MaxSessions = 10
		c.Shared = shared
	})
	for slot := 0; slot < 3; slot++ {
		s, err := dialClient(t, l, "alice", testToken, func(c *DialConfig) { c.Slot = slot })
		if err != nil {
			t.Fatalf("Dial(slot %d): %v", slot, err)
		}
		defer s.Close()
	}
	waitFor(t, 5*time.Second, "oldest session evicted", func() bool {
		return l.Counters().ClientSessionsEvicted >= 1 && len(l.Sessions()) == 2
	})
	if got := l.Counters().SessionsCreated; got != 3 {
		t.Fatalf("SessionsCreated = %d, want 3", got)
	}
	// The evicted session's lease is released immediately (no resume grace),
	// so the data plane sees one release and two live reservations.
	waitFor(t, 3*time.Second, "evicted lease released", func() bool {
		_, release, _, _ := dp.counts()
		return release == 1 && dp.reservedCount() == 2
	})
	if got := shared.tokenCount("alice"); got != 2 {
		t.Fatalf("live resume tokens = %d, want 2", got)
	}
	// A second client is unaffected by alice's cap.
	if s, err := dialClient(t, l, "alice", testToken, func(c *DialConfig) { c.Slot = 3 }); err != nil {
		t.Fatalf("Dial(slot 3): %v", err)
	} else {
		defer s.Close()
	}
	waitFor(t, 5*time.Second, "cap still enforced", func() bool {
		return len(l.Sessions()) == 2 && l.Counters().ClientSessionsEvicted >= 2
	})
}

// H4: revoking a client closes its live session immediately, drops its resume
// tokens (releasing the lease) and stops new sessions from being created.
func TestRevocationClosesLiveSessionAndDropsToken(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	dp := newFakeDataPlane()
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.DataPlane = dp
		c.ResumeGrace = 30 * time.Second
	})
	sess, err := dialClient(t, l, "alice", testToken, nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer sess.Close()
	if sess.Auth.SessionToken == "" {
		t.Fatal("AUTH_OK carried no resume token")
	}
	shared := l.shared
	if got := shared.tokenCount("alice"); got != 1 {
		t.Fatalf("resume tokens = %d, want 1", got)
	}
	before := l.Counters()
	reg.Revoke("alice")
	waitFor(t, 5*time.Second, "live session closed on revoke", func() bool {
		c := l.Counters()
		return len(l.Sessions()) == 0 && c.SessionsClosed == before.SessionsClosed+1
	})
	// No resume grace for a revoked client: the token is gone and the lease
	// is released at once.
	if got := shared.tokenCount("alice"); got != 0 {
		t.Fatalf("resume tokens after revoke = %d, want 0", got)
	}
	waitFor(t, 3*time.Second, "lease released on revoke", func() bool {
		_, release, _, _ := dp.counts()
		return release == 1 && dp.reservedCount() == 0
	})
	if _, ok := reg.Key("alice"); ok {
		t.Fatal("registry still returns a key for a revoked client")
	}
	// A fresh dial cannot create a session any more.
	unknownBefore := l.Counters().UnknownUfrag
	if s, err := dialClient(t, l, "alice", testToken, func(c *DialConfig) { c.AuthTimeout = 1200 * time.Millisecond }); err == nil {
		_ = s.Close()
		t.Fatal("Dial succeeded for a revoked client")
	}
	waitFor(t, 3*time.Second, "unknown ufrag counted", func() bool {
		return l.Counters().UnknownUfrag > unknownBefore
	})
	if got := l.Counters().SessionsCreated; got != before.SessionsCreated {
		t.Fatalf("revoked client created a session: %d -> %d", before.SessionsCreated, got)
	}

	// Removing the client (Set with a nil key) is the other revocation path:
	// the registry drops it, and re-adding it lets a client connect again.
	reg.Set("alice", nil, false)
	if _, ok := reg.Key("alice"); ok {
		t.Fatal("registry kept a removed client")
	}
	reg.Set("alice", CredentialKey(testToken), false)
	if _, ok := reg.Key("alice"); !ok {
		t.Fatal("re-added client is missing")
	}
}

// M2: credentials derived for the next window (client clock ahead) and the
// previous one (clock behind) resolve; older windows do not.
func TestRegistryCredentialWindowAhead(t *testing.T) {
	reg := NewRegistry()
	key := CredentialKey(testToken)
	reg.Set("alice", key, false)
	w := WindowFor(time.Now())
	for _, off := range []int64{-1, 0, 1} {
		c := DeriveCredentials("alice", key, w+off)
		e, ok := reg.Lookup(c.ServerUfrag)
		if !ok {
			t.Fatalf("window %+d did not resolve", off)
		}
		if e.creds.ClientUfrag != c.ClientUfrag || e.creds.ServerPwd != c.ServerPwd {
			t.Fatalf("window %+d resolved to different credentials", off)
		}
	}
	for _, off := range []int64{-2, 2} {
		c := DeriveCredentials("alice", key, w+off)
		if _, ok := reg.Lookup(c.ServerUfrag); ok {
			t.Fatalf("window %+d resolved, want miss", off)
		}
	}
}

// M5: a client record with an expires_at is refused once the time passes.
func TestRegistryClientExpiry(t *testing.T) {
	reg := NewRegistry()
	now := time.Now()
	reg.SetClock(func() time.Time { return now })
	key := CredentialKey(testToken)
	reg.SetWithExpiry("alice", key, false, now.Add(2*time.Second).Unix())
	c := DeriveCredentials("alice", key, WindowFor(now))
	if _, ok := reg.Lookup(c.ServerUfrag); !ok {
		t.Fatal("expiring client did not resolve before its expiry")
	}
	if _, ok := reg.Key("alice"); !ok {
		t.Fatal("Key() refused an unexpired client")
	}
	now = now.Add(3 * time.Second)
	if _, ok := reg.Lookup(c.ServerUfrag); ok {
		t.Fatal("expired client still resolves (old window)")
	}
	if _, ok := reg.Lookup(DeriveCredentials("alice", key, WindowFor(now)).ServerUfrag); ok {
		t.Fatal("expired client still resolves (current window)")
	}
	if _, ok := reg.Key("alice"); ok {
		t.Fatal("Key() returned a key for an expired client")
	}
	if got := reg.Clients(); len(got) != 0 {
		t.Fatalf("Clients() = %v, want empty after expiry", got)
	}
	// Extending the expiry brings the client back.
	reg.SetWithExpiry("alice", key, false, now.Add(time.Hour).Unix())
	if _, ok := reg.Lookup(DeriveCredentials("alice", key, WindowFor(now)).ServerUfrag); !ok {
		t.Fatal("extended client does not resolve")
	}
}

// M8: AUTH_OK carries the server's real gateway when the data plane knows it,
// and the client falls back to x.y.z.1 otherwise.
func TestAuthOKCarriesGateway(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	dp := &gatewayDataPlane{fakeDataPlane: newFakeDataPlane(), gw: "10.88.0.254"}
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.DataPlane = dp
		c.ResumeGrace = -1
	})
	sess, err := dialClient(t, l, "alice", testToken, nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer sess.Close()
	if sess.Auth.Gateway != "10.88.0.254" {
		t.Fatalf("AUTH_OK gateway = %q, want 10.88.0.254", sess.Auth.Gateway)
	}
	if got := sess.Info().Gateway; got != "10.88.0.254" {
		t.Fatalf("Info().Gateway = %q, want 10.88.0.254", got)
	}
	if got := sess.Info().DNS; got != "10.88.0.1" {
		t.Fatalf("Info().DNS = %q, want 10.88.0.1", got)
	}

	// Without a gateway provider the client derives x.y.z.1 from its lease.
	reg2 := newRegistry(t, map[string]string{"bob": testToken})
	l2 := startListener(t, reg2, func(c *ListenerConfig) {
		c.DataPlane = newFakeDataPlane()
		c.ResumeGrace = -1
	})
	s2, err := dialClient(t, l2, "bob", testToken, nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer s2.Close()
	if s2.Auth.Gateway != "10.88.0.1" {
		t.Fatalf("AUTH_OK gateway = %q, want the data plane DNS address 10.88.0.1", s2.Auth.Gateway)
	}
	if got := s2.Info().Gateway; got != GatewayForVPNIP(s2.Auth.VPNIP) {
		t.Fatalf("Info().Gateway = %q, want %q", got, GatewayForVPNIP(s2.Auth.VPNIP))
	}
}

// M6: resume tokens live in the SharedState, so a session that resumes on a
// different listener of the same server keeps its lease.
func TestResumeAcrossListenersSharingState(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	dp := newFakeDataPlane()
	shared := NewSharedState(0)
	hook := func(c *ListenerConfig) {
		c.DataPlane = dp
		c.ResumeGrace = 10 * time.Second
		c.Shared = shared
	}
	l1 := startListener(t, reg, hook)
	l2 := startListener(t, reg, hook)
	s1, err := dialClient(t, l1, "alice", testToken, nil)
	if err != nil {
		t.Fatalf("Dial(l1): %v", err)
	}
	defer s1.Close()
	tok, vip := s1.Auth.SessionToken, s1.Auth.VPNIP
	if tok == "" || vip == "" {
		t.Fatalf("AUTH_OK = %+v", s1.Auth)
	}
	if got := shared.tokenCount("alice"); got != 1 {
		t.Fatalf("resume tokens = %d, want 1", got)
	}
	s2, err := dialClient(t, l2, "alice", testToken, func(c *DialConfig) {
		c.ResumeToken = tok
		c.Slot = 1
	})
	if err != nil {
		t.Fatalf("Dial(l2, resume): %v", err)
	}
	defer s2.Close()
	if s2.Auth.VPNIP != vip {
		t.Fatalf("resume on l2 got lease %s, want %s", s2.Auth.VPNIP, vip)
	}
	if reserve, _, _, _ := dp.counts(); reserve != 1 {
		t.Fatalf("data plane Reserve called %d times, want 1", reserve)
	}
	// Resume counters live in the SharedState, so every listener of the
	// server reports the same totals.
	if got := l2.Counters().ResumeHits; got != 1 {
		t.Fatalf("l2 ResumeHits = %d, want 1", got)
	}
	if got := l1.Counters().ResumeHits; got != 1 {
		t.Fatalf("l1 ResumeHits = %d, want 1 (shared counter)", got)
	}
	// The old session was handed over: it is gone from l1, and l2 has the
	// only live session.
	waitFor(t, 5*time.Second, "old session handed over", func() bool {
		return len(l1.Sessions()) == 0 && len(l2.Sessions()) == 1
	})
}

// L1: a binary ctrl frame (echo) before AUTH is ignored and counted, never
// answered.
func TestEchoBeforeAuthIgnored(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	dp := newFakeDataPlane()
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.DataPlane = dp
		c.ResumeGrace = -1
	})
	sess, err := dialClient(t, l, "alice", testToken, func(c *DialConfig) { c.skipAuth = true })
	if err != nil {
		t.Fatalf("Dial(skipAuth): %v", err)
	}
	defer sess.Close()
	srv := waitSession(t, l, 5*time.Second)
	if err := sess.SendEcho([]byte("before-auth")); err != nil {
		t.Fatalf("SendEcho: %v", err)
	}
	waitFor(t, 3*time.Second, "pre-auth echo counted", func() bool {
		return srv.Counters().RxUnauthed >= 1
	})
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	if n, _, err := sess.WaitEcho(ctx, 1); err == nil {
		t.Fatalf("echo acknowledged before AUTH (count=%d)", n)
	} else if !strings.Contains(err.Error(), "deadline") && !strings.Contains(err.Error(), "context") {
		t.Fatalf("WaitEcho error = %v, want a timeout", err)
	}
}
