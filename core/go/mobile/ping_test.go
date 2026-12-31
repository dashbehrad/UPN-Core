package mobile

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/transportiface"
)

// fakePingSession is a transportiface.Session whose Ping behaviour is
// controlled by the test; every other method is an unused stub.
type fakePingSession struct {
	ping func(ctx context.Context) (time.Duration, error)

	mu       sync.Mutex
	deadline time.Duration // remaining deadline seen by the last Ping call
	calls    int
}

func (f *fakePingSession) Ping(ctx context.Context) (time.Duration, error) {
	if dl, ok := ctx.Deadline(); ok {
		f.mu.Lock()
		f.deadline = time.Until(dl)
		f.calls++
		f.mu.Unlock()
	}
	return f.ping(ctx)
}

func (f *fakePingSession) seenDeadline() (time.Duration, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.deadline, f.calls
}

func (f *fakePingSession) Tun() transportiface.PacketChannel { return nil }
func (f *fakePingSession) OpenStream(context.Context, string) (transportiface.Stream, error) {
	return nil, errors.New("not implemented")
}
func (f *fakePingSession) Resolve(context.Context, string, uint16) ([]net.IP, error) {
	return nil, errors.New("not implemented")
}
func (f *fakePingSession) Probe(context.Context) (transportiface.ProbeResult, error) {
	return transportiface.ProbeResult{}, errors.New("not implemented")
}
func (f *fakePingSession) Info() transportiface.SessionInfo { return transportiface.SessionInfo{} }
func (f *fakePingSession) Stats() transportiface.Stats      { return transportiface.Stats{} }
func (f *fakePingSession) Done() <-chan struct{}            { return make(chan struct{}) }
func (f *fakePingSession) Close() error                     { return nil }

func newPingTestSession(fake *fakePingSession) *Session {
	return &Session{
		ctx:  context.Background(),
		sess: fake,
	}
}

func TestPingReturnsRoundedRTT(t *testing.T) {
	for _, tc := range []struct {
		name string
		rtt  time.Duration
		want int64
	}{
		{"fraction rounds down", 42_400 * time.Microsecond, 42},
		{"fraction rounds up", 42_600 * time.Microsecond, 43},
		{"sub-millisecond is at least 1", 200 * time.Microsecond, 1},
		{"zero is at least 1", 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePingSession{ping: func(context.Context) (time.Duration, error) {
				return tc.rtt, nil
			}}
			s := newPingTestSession(fake)
			got, err := s.Ping(4000)
			if err != nil {
				t.Fatalf("Ping: %v", err)
			}
			if got != tc.want {
				t.Fatalf("Ping = %d ms, want %d", got, tc.want)
			}
		})
	}
}

func TestPingDefaultTimeoutWhenNonPositive(t *testing.T) {
	for _, timeoutMs := range []int{0, -1, -5000} {
		fake := &fakePingSession{ping: func(context.Context) (time.Duration, error) {
			return 10 * time.Millisecond, nil
		}}
		s := newPingTestSession(fake)
		if _, err := s.Ping(timeoutMs); err != nil {
			t.Fatalf("Ping(%d): %v", timeoutMs, err)
		}
		dl, calls := fake.seenDeadline()
		if calls != 1 {
			t.Fatalf("Ping(%d): fake called %d times, want 1", timeoutMs, calls)
		}
		if dl <= 3*time.Second || dl > defaultPingTimeout {
			t.Fatalf("Ping(%d): deadline %v, want ~%v", timeoutMs, dl, defaultPingTimeout)
		}
	}
}

func TestPingTimeoutCap(t *testing.T) {
	fake := &fakePingSession{ping: func(context.Context) (time.Duration, error) {
		return 10 * time.Millisecond, nil
	}}
	s := newPingTestSession(fake)
	if _, err := s.Ping(60000); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	dl, _ := fake.seenDeadline()
	if dl <= maxPingTimeout-time.Second || dl > maxPingTimeout {
		t.Fatalf("deadline %v, want capped at ~%v", dl, maxPingTimeout)
	}
}

func TestPingExplicitTimeout(t *testing.T) {
	fake := &fakePingSession{ping: func(context.Context) (time.Duration, error) {
		return 10 * time.Millisecond, nil
	}}
	s := newPingTestSession(fake)
	if _, err := s.Ping(1500); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	dl, _ := fake.seenDeadline()
	if dl <= 500*time.Millisecond || dl > 1500*time.Millisecond {
		t.Fatalf("deadline %v, want ~1.5s", dl)
	}
}

func TestPingTimeoutError(t *testing.T) {
	fake := &fakePingSession{ping: func(ctx context.Context) (time.Duration, error) {
		<-ctx.Done()
		return 0, ctx.Err()
	}}
	s := newPingTestSession(fake)
	start := time.Now()
	got, err := s.Ping(50)
	if err == nil {
		t.Fatalf("Ping = %d, want timeout error", got)
	}
	if err.Error() != "ping timed out" {
		t.Fatalf("Ping error = %q, want %q", err, "ping timed out")
	}
	if got != 0 {
		t.Fatalf("Ping RTT = %d on timeout, want 0", got)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Ping took %v, timeout not enforced", elapsed)
	}
}

func TestPingPropagatesUnderlyingError(t *testing.T) {
	boom := errors.New("webrtc: send ping: ctrl channel closed")
	fake := &fakePingSession{ping: func(context.Context) (time.Duration, error) {
		return 0, boom
	}}
	s := newPingTestSession(fake)
	got, err := s.Ping(1000)
	if !errors.Is(err, boom) {
		t.Fatalf("Ping error = %v, want %v", err, boom)
	}
	if got != 0 {
		t.Fatalf("Ping RTT = %d on error, want 0", got)
	}
}

func TestPingNoActiveSession(t *testing.T) {
	for _, s := range []*Session{{}, {ctx: context.Background()}} {
		got, err := s.Ping(1000)
		if err == nil || err.Error() != "no active session" {
			t.Fatalf("Ping error = %v, want %q", err, "no active session")
		}
		if got != 0 {
			t.Fatalf("Ping RTT = %d, want 0", got)
		}
	}
}

// TestPingUsesSessionCapturedAtCallStart replaces the active session while the
// ping is in flight: the call must keep using the session it copied under the
// mutex and must not touch the replacement.
func TestPingUsesSessionCapturedAtCallStart(t *testing.T) {
	release := make(chan struct{})
	fake := &fakePingSession{ping: func(ctx context.Context) (time.Duration, error) {
		select {
		case <-release:
			return 25 * time.Millisecond, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}}
	s := newPingTestSession(fake)

	type result struct {
		ms  int64
		err error
	}
	done := make(chan result, 1)
	go func() {
		ms, err := s.Ping(2000)
		done <- result{ms, err}
	}()

	// Wait until the fake is actually pinged, then swap the session.
	deadline := time.Now().Add(time.Second)
	for {
		if _, calls := fake.seenDeadline(); calls == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("fake session was never pinged")
		}
		time.Sleep(time.Millisecond)
	}
	replacement := &fakePingSession{ping: func(context.Context) (time.Duration, error) {
		t.Error("replacement session must not be pinged")
		return 99 * time.Millisecond, nil
	}}
	s.mu.Lock()
	s.sess = replacement
	s.mu.Unlock()
	close(release)

	res := <-done
	if res.err != nil {
		t.Fatalf("Ping: %v", res.err)
	}
	if res.ms != 25 {
		t.Fatalf("Ping = %d ms, want 25", res.ms)
	}
	if _, calls := replacement.seenDeadline(); calls != 0 {
		t.Fatalf("replacement pinged %d times, want 0", calls)
	}
}
