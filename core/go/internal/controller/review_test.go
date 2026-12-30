package controller

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/transportiface"
	"github.com/upn-network/upn/core/go/internal/webrtc"
)

// authErrorTransport delegates to the real transport but returns queued
// errors for Connect calls after the first (the initial connect), so the
// reconnect loop can be driven through specific AUTH rejection codes (M9).
type authErrorTransport struct {
	inner transportiface.Transport

	mu    sync.Mutex
	calls int
	errs  []error
}

func (a *authErrorTransport) Name() string { return a.inner.Name() }

func (a *authErrorTransport) Connect(ctx context.Context, cfg transportiface.SessionConfig) (transportiface.Session, error) {
	a.mu.Lock()
	a.calls++
	var err error
	if a.calls > 1 && len(a.errs) > 0 {
		err = a.errs[0]
		a.errs = a.errs[1:]
	}
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return a.inner.Connect(ctx, cfg)
}

func (a *authErrorTransport) callCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls
}

// slotRecordingTransport records the credential slot of every Connect call
// and can fail a number of them before delegating to the real transport.
type slotRecordingTransport struct {
	inner    transportiface.Transport
	failNext int

	mu    sync.Mutex
	slots []int
}

func (s *slotRecordingTransport) Name() string { return s.inner.Name() }

func (s *slotRecordingTransport) Connect(ctx context.Context, cfg transportiface.SessionConfig) (transportiface.Session, error) {
	s.mu.Lock()
	s.slots = append(s.slots, cfg.Slot)
	fail := len(s.slots) > 1 && s.failNext > 0
	if fail {
		s.failNext--
	}
	s.mu.Unlock()
	if fail {
		return nil, errors.New("simulated dial failure")
	}
	return s.inner.Connect(ctx, cfg)
}

func (s *slotRecordingTransport) recorded() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]int(nil), s.slots...)
}

// TestReconnectRotatesCredentialSlots: each reconnect attempt uses the next
// credential slot, so a redial after the server lost the old session never
// reuses the ufrag of the dead session (M9).
func TestReconnectRotatesCredentialSlots(t *testing.T) {
	dp := newPongDataPlane(true)
	c, l, dev, _ := setupTUNController(t, dp)
	tr := &slotRecordingTransport{
		inner: &webrtc.Transport{Dial: webrtc.DialConfig{
			IncludeLoopback: true,
			Timeouts:        webrtc.Timeouts{Keepalive: 2 * time.Second, Disconnected: 3 * time.Second, Failed: 4 * time.Second},
		}},
		failNext: 2,
	}
	c.SetWebRTCTransport(tr)
	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitStateWithin(t, c, StateDataPlaneOperational, 15*time.Second)

	sessions := l.Sessions()
	if len(sessions) != 1 {
		t.Fatalf("server sessions = %d, want 1", len(sessions))
	}
	if err := sessions[0].Close(); err != nil {
		t.Fatalf("close server session: %v", err)
	}
	deadline := time.Now().Add(25 * time.Second)
	for {
		st := c.Stats()
		if st.State == StateDataPlaneOperational && st.Reconnects >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no reconnect: state=%s stage=%s reconnects=%d last_error=%q", st.State, st.Stage, st.Reconnects, c.Status().LastError)
		}
		time.Sleep(20 * time.Millisecond)
	}
	slots := tr.recorded()
	// 1 initial connect + 2 failed reconnect attempts + 1 successful one.
	if len(slots) < 4 {
		t.Fatalf("Connect called %d times (%v), want at least 4", len(slots), slots)
	}
	for i := 1; i < len(slots); i++ {
		want := (slots[1] + i - 1) % webrtc.CredentialSlots
		if slots[i] != want {
			t.Fatalf("Connect slot sequence = %v; attempt %d used slot %d, want %d (next slot after the first reconnect slot %d)", slots, i, slots[i], want, slots[1])
		}
	}
	if slots[1] == slots[0] {
		t.Fatalf("first reconnect reused the initial slot %d (%v)", slots[0], slots)
	}
	if n := dev.refreshCount(); n < 3 {
		t.Fatalf("RefreshBypass called %d times, want one per reconnect attempt (3)", n)
	}
	for _, ips := range dev.refreshedIPs() {
		if len(ips) != 1 || ips[0] != "127.0.0.1" {
			t.Fatalf("RefreshBypass(%v), want [127.0.0.1]", ips)
		}
	}
	_ = c.Disconnect()
}

// TestReconnectStopsOnPermanentAuthReject: a permanent AUTH rejection
// ("revoked", "client_mismatch", "auth_failed", "bad_auth") cannot succeed on
// another slot, so the reconnect loop stops and reports an error instead of
// redialling forever (M9).
func TestReconnectStopsOnPermanentAuthReject(t *testing.T) {
	dp := newPongDataPlane(true)
	c, l, _, _ := setupTUNController(t, dp)
	tr := &authErrorTransport{
		inner: &webrtc.Transport{Dial: webrtc.DialConfig{
			IncludeLoopback: true,
			Timeouts:        webrtc.Timeouts{Keepalive: 2 * time.Second, Disconnected: 3 * time.Second, Failed: 4 * time.Second},
		}},
		errs: []error{&webrtc.AuthRejectedError{Code: "revoked", Message: "client is unknown, revoked or expired"}},
	}
	c.SetWebRTCTransport(tr)
	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitStateWithin(t, c, StateDataPlaneOperational, 15*time.Second)

	sessions := l.Sessions()
	if len(sessions) != 1 {
		t.Fatalf("server sessions = %d, want 1", len(sessions))
	}
	if err := sessions[0].Close(); err != nil {
		t.Fatalf("close server session: %v", err)
	}

	st := waitStateWithin(t, c, StateError, 20*time.Second)
	if st.Stage != StageAuthRejected {
		t.Fatalf("stage = %q, want %q", st.Stage, StageAuthRejected)
	}
	if !strings.Contains(c.Status().LastError, "revoked") {
		t.Fatalf("last_error = %q, want it to mention the revoked rejection", c.Status().LastError)
	}
	if st.ActiveTransport != "" || st.SessionVerified {
		t.Fatalf("after a permanent reject: active_transport=%q session_verified=%v, want empty/false", st.ActiveTransport, st.SessionVerified)
	}
	if c.Stats().HasResumeToken {
		t.Fatal("resume token must be cleared after a permanent reject")
	}
	if dev := c.tun.Device(); dev != nil {
		t.Fatalf("TUN adapter still active after a permanent reject: %v", dev.Name())
	}
	// It must stay failed: exactly one reconnect dial was attempted.
	time.Sleep(1500 * time.Millisecond)
	after := c.Stats()
	if after.State != StateError || after.Reconnects != 0 {
		t.Fatalf("after permanent reject: state=%s reconnects=%d, want error/0", after.State, after.Reconnects)
	}
	if calls := tr.callCount(); calls != 2 {
		t.Fatalf("Connect called %d times, want 2 (initial + one rejected reconnect)", calls)
	}
	_ = c.Disconnect()
}

// TestReconnectRetriesTransientAuthErrors: timing and load rejections
// (auth_timeout, pool_exhausted, no_dtls) are retried, and the reconnect then
// completes normally (M9).
func TestReconnectRetriesTransientAuthErrors(t *testing.T) {
	dp := newPongDataPlane(true)
	c, l, _, _ := setupTUNController(t, dp)
	tr := &authErrorTransport{
		inner: &webrtc.Transport{Dial: webrtc.DialConfig{
			IncludeLoopback: true,
			Timeouts:        webrtc.Timeouts{Keepalive: 2 * time.Second, Disconnected: 3 * time.Second, Failed: 4 * time.Second},
		}},
		errs: []error{
			&webrtc.AuthRejectedError{Code: "auth_timeout", Message: "no AUTH within the allowed time"},
			&webrtc.AuthRejectedError{Code: "pool_exhausted", Message: "temporary"},
		},
	}
	c.SetWebRTCTransport(tr)
	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitStateWithin(t, c, StateDataPlaneOperational, 15*time.Second)
	sessions := l.Sessions()
	if len(sessions) != 1 {
		t.Fatalf("server sessions = %d, want 1", len(sessions))
	}
	if err := sessions[0].Close(); err != nil {
		t.Fatalf("close server session: %v", err)
	}
	deadline := time.Now().Add(25 * time.Second)
	for {
		st := c.Stats()
		if st.State == StateDataPlaneOperational && st.Reconnects >= 1 {
			break
		}
		if st.State == StateError {
			t.Fatalf("transient auth errors ended in error: stage=%s last_error=%q", st.Stage, c.Status().LastError)
		}
		if time.Now().After(deadline) {
			t.Fatalf("no reconnect after transient auth errors: state=%s stage=%s", st.State, st.Stage)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if calls := tr.callCount(); calls < 4 {
		t.Fatalf("Connect called %d times, want at least 4 (initial + 2 transient + success)", calls)
	}
	_ = c.Disconnect()
}

// TestSystemProxyUnsupportedKeepsLocalProxy: on a platform without system
// proxy support (Linux) System Proxy mode keeps the session and the local
// proxy up and explains the limitation in fallback_reason instead of failing
// the connection (M12). As non-root the default TUN mode falls back to System
// Proxy first, which is exactly the path a Linux desktop takes.
func TestSystemProxyUnsupportedKeepsLocalProxy(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("ErrUnsupported is the non-Windows behaviour")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can activate a real TUN adapter, so System Proxy would not be reached")
	}
	dp := newPongDataPlane(true)
	l := startWebRTCListener(t, dp)
	c, _ := newWebRTCController(t, l)
	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	st := waitStateWithin(t, c, StateDataPlaneOperational, 15*time.Second)
	if st.ActiveTransport != "webrtc" {
		t.Fatalf("active_transport = %q, want webrtc", st.ActiveTransport)
	}
	if st.LocalProxyAddr == "" {
		t.Fatal("local proxy should be running")
	}
	if !strings.Contains(st.FallbackReason, "system_proxy_unsupported: local proxy only at "+st.LocalProxyAddr) {
		t.Fatalf("fallback_reason = %q, want it to report system_proxy_unsupported for %s", st.FallbackReason, st.LocalProxyAddr)
	}
	if !strings.Contains(st.FallbackReason, "tun_unavailable") {
		t.Fatalf("fallback_reason = %q, want the TUN fallback reason to be kept too", st.FallbackReason)
	}
	_ = c.Disconnect()
}
