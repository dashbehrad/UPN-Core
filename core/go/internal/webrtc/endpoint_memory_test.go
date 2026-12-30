package webrtc

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/netmemory"
	"github.com/upn-network/upn/core/go/internal/transportiface"
)

func memoryEndpoint(l *Listener) transportiface.Endpoint {
	ep := l.Endpoint()
	return transportiface.Endpoint{Address: ep.Addr, Port: ep.Port, Fingerprint: ep.Fingerprint}
}

func endpointKeyOf(ep transportiface.Endpoint) string { return endpointKey(ep) }

func memorySessionConfig(endpoints ...transportiface.Endpoint) transportiface.SessionConfig {
	return transportiface.SessionConfig{
		Endpoints:   endpoints,
		ClientID:    "alice",
		AuthToken:   testToken,
		MTU:         1100,
		AuthTimeout: 3 * time.Second,
	}
}

func TestApplyEndpointMemoryOrdersByNetworkAndLock(t *testing.T) {
	mem := netmemory.Open("")
	a := transportiface.Endpoint{Address: "203.0.113.5", Port: 3478}
	b := transportiface.Endpoint{Address: "203.0.113.5", Port: 8443}
	c := transportiface.Endpoint{Address: "203.0.113.5", Port: 2053}
	// b won on this network, c failed.
	mem.RecordSuccess("home", endpointKey(b), 40*time.Millisecond)
	mem.RecordFailure("home", endpointKey(c))

	got := applyEndpointMemory(mem, "home", "", []transportiface.Endpoint{a, b, c})
	if len(got) != 3 || got[0].Port != 8443 || got[1].Port != 3478 || got[2].Port != 2053 {
		t.Fatalf("order on home = %+v, want 8443, 3478, 2053", got)
	}
	// Another network keeps the profile order (no history there).
	got = applyEndpointMemory(mem, "office", "", []transportiface.Endpoint{a, b, c})
	if got[0].Port != 3478 || got[1].Port != 8443 || got[2].Port != 2053 {
		t.Fatalf("order on office = %+v, want profile order", got)
	}
	// A strict lock returns only the locked endpoint, even though b won.
	got = applyEndpointMemory(mem, "home", "3478", []transportiface.Endpoint{a, b, c})
	if len(got) != 1 || got[0].Port != 3478 {
		t.Fatalf("locked order = %+v, want only 3478", got)
	}
	// A lock that matches nothing falls back to the automatic order.
	got = applyEndpointMemory(mem, "home", "9999", []transportiface.Endpoint{a, b, c})
	if len(got) != 3 || got[0].Port != 8443 {
		t.Fatalf("unmatched lock order = %+v, want automatic order", got)
	}
	// Without a memory the lock is still honoured.
	got = applyEndpointMemory(nil, "home", "8443", []transportiface.Endpoint{a, b, c})
	if len(got) != 1 || got[0].Port != 8443 {
		t.Fatalf("lock without memory = %+v, want only 8443", got)
	}
	// A single endpoint is never reordered or dropped.
	got = applyEndpointMemory(mem, "home", "3478", []transportiface.Endpoint{a})
	if len(got) != 1 || got[0].Port != 3478 {
		t.Fatalf("single endpoint = %+v", got)
	}
}

func TestTransportStrictLockOnlyTriesLockedEndpoint(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	la := startListener(t, reg, nil)
	lb := startListener(t, reg, nil)
	ea, eb := memoryEndpoint(la), memoryEndpoint(lb)

	mem := netmemory.Open("")
	// The memory prefers B; the lock names A.
	mem.RecordSuccess("lockednet", endpointKeyOf(eb), 30*time.Millisecond)
	tr := &Transport{
		Dial:            DialConfig{IncludeLoopback: true, MTU: 1100, AuthTimeout: 3 * time.Second},
		AttemptTimeout:  3 * time.Second,
		EndpointStagger: 30 * time.Second,
		Memory:          mem,
		NetworkKey:      "lockednet",
		// Lock on A's port: only A may be tried, even though B won last time.
		EndpointLock: strconv.Itoa(ea.Port),
	}
	portA := endpointKeyOf(ea)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := tr.Connect(ctx, memorySessionConfig(ea, eb))
	if err != nil {
		t.Fatalf("Connect with lock on A: %v", err)
	}
	defer sess.Close()
	if got := sess.Info().Endpoint; got != portA {
		t.Fatalf("session endpoint = %q, want the locked endpoint %q", got, portA)
	}
}

func TestTransportUnmatchedLockFallsBackToAutomaticOrder(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	la := startListener(t, reg, nil)
	lb := startListener(t, reg, nil)
	ea, eb := memoryEndpoint(la), memoryEndpoint(lb)

	mem := netmemory.Open("")
	mem.RecordSuccess("autonet", endpointKeyOf(eb), 30*time.Millisecond)
	tr := &Transport{
		Dial:            DialConfig{IncludeLoopback: true, MTU: 1100, AuthTimeout: 3 * time.Second},
		AttemptTimeout:  3 * time.Second,
		EndpointStagger: 30 * time.Second,
		Memory:          mem,
		NetworkKey:      "autonet",
		EndpointLock:    "9999", // matches neither endpoint
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := tr.Connect(ctx, memorySessionConfig(ea, eb))
	if err != nil {
		t.Fatalf("Connect with unmatched lock: %v", err)
	}
	defer sess.Close()
	if got, want := sess.Info().Endpoint, endpointKeyOf(eb); got != want {
		t.Fatalf("session endpoint = %q, want the learned winner %q", got, want)
	}
}

func TestTransportRecordsSuccessAndFailure(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	l := startListener(t, reg, nil)
	good := memoryEndpoint(l)
	deadPort, _ := blackholeUDP(t)
	dead := transportiface.Endpoint{Address: "127.0.0.1", Port: deadPort, Fingerprint: good.Fingerprint}

	mem := netmemory.Open("")
	tr := &Transport{
		Dial:            DialConfig{IncludeLoopback: true, MTU: 1100, AuthTimeout: 3 * time.Second},
		AttemptTimeout:  time.Second,
		EndpointStagger: -1, // sequential: dead fails, then good is tried
		Memory:          mem,
		NetworkKey:      "learnnet",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	sess, err := tr.Connect(ctx, memorySessionConfig(dead, good))
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer sess.Close()
	if got, want := sess.Info().Endpoint, endpointKeyOf(good); got != want {
		t.Fatalf("session endpoint = %q, want %q", got, want)
	}

	s := mem.Summary("learnnet")
	if s.LastWinner != endpointKeyOf(good) {
		t.Fatalf("last winner = %q, want %q", s.LastWinner, endpointKeyOf(good))
	}
	var deadS, goodS *netmemory.CandidateSummary
	for i := range s.Candidates {
		switch s.Candidates[i].Candidate {
		case endpointKeyOf(dead):
			deadS = &s.Candidates[i]
		case endpointKeyOf(good):
			goodS = &s.Candidates[i]
		}
	}
	if deadS == nil || deadS.Fail != 1 || !deadS.Cooling {
		t.Fatalf("dead endpoint record = %+v, want 1 failure and cooling", deadS)
	}
	if goodS == nil || goodS.OK != 1 || goodS.SuccessRate != 1 || goodS.EmaMs <= 0 {
		t.Fatalf("good endpoint record = %+v, want 1 success with a latency", goodS)
	}
	// The learned order now tries the good endpoint first.
	if order := mem.Order("learnnet", []string{endpointKeyOf(dead), endpointKeyOf(good)}, ""); order[0] != endpointKeyOf(good) {
		t.Fatalf("order after learning = %v, want the good endpoint first", order)
	}
}

func TestTransportAuthRejectedEndpointFallsBackAndIsRecorded(t *testing.T) {
	// A listener that does not know alice's token rejects the AUTH; the second
	// listener accepts it. The rejected endpoint is recorded as a failure.
	wrongReg := newRegistry(t, map[string]string{"alice": "ffffffffffffffffffffffffffffffffffffffffffffffff"})
	bad := memoryEndpoint(startListener(t, wrongReg, nil))
	rightReg := newRegistry(t, map[string]string{"alice": testToken})
	good := memoryEndpoint(startListener(t, rightReg, nil))

	mem := netmemory.Open("")
	tr := &Transport{
		Dial:            DialConfig{IncludeLoopback: true, MTU: 1100, AuthTimeout: 3 * time.Second},
		AttemptTimeout:  5 * time.Second,
		EndpointStagger: -1,
		Memory:          mem,
		NetworkKey:      "authnet",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	sess, err := tr.Connect(ctx, memorySessionConfig(bad, good))
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer sess.Close()
	if got, want := sess.Info().Endpoint, endpointKeyOf(good); got != want {
		t.Fatalf("session endpoint = %q, want %q", got, want)
	}
	s := mem.Summary("authnet")
	if len(s.Candidates) != 2 {
		t.Fatalf("candidates = %+v, want both endpoints recorded", s.Candidates)
	}
	for _, c := range s.Candidates {
		if c.Candidate == endpointKeyOf(bad) && c.Fail != 1 {
			t.Fatalf("rejected endpoint = %+v, want 1 failure", c)
		}
		if c.Candidate == endpointKeyOf(good) && c.OK != 1 {
			t.Fatalf("good endpoint = %+v, want 1 success", c)
		}
	}
}

func TestTransportAdaptiveStaggerUsesEMA(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	l := startListener(t, reg, nil)
	good := memoryEndpoint(l)
	deadPort, _ := blackholeUDP(t)
	dead := transportiface.Endpoint{Address: "127.0.0.1", Port: deadPort, Fingerprint: good.Fingerprint}
	cfg := memorySessionConfig(dead, good)

	run := func(tr *Transport) time.Duration {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		start := time.Now()
		sess, err := tr.Connect(ctx, cfg)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		_ = sess.Close()
		return elapsed
	}

	// With a 100 ms EMA for the first (dead) endpoint the stagger is the
	// 700 ms floor instead of the 2 s default.
	mem := netmemory.Open("")
	mem.RecordSuccess("fastnet", endpointKeyOf(dead), 100*time.Millisecond)
	adaptive := &Transport{
		Dial:           DialConfig{IncludeLoopback: true, MTU: 1100, AuthTimeout: 3 * time.Second},
		AttemptTimeout: 5 * time.Second,
		Memory:         mem,
		NetworkKey:     "fastnet",
	}
	if d := mem.Stagger("fastnet", endpointKeyOf(dead)); d != netmemory.MinStagger {
		t.Fatalf("stagger for a 100 ms EMA = %v, want %v", d, netmemory.MinStagger)
	}
	fast := run(adaptive)
	plain := run(&Transport{
		Dial:           DialConfig{IncludeLoopback: true, MTU: 1100, AuthTimeout: 3 * time.Second},
		AttemptTimeout: 5 * time.Second,
	})
	if fast >= plain {
		t.Fatalf("adaptive stagger (%v) did not beat the default stagger (%v)", fast, plain)
	}
	if plain-fast < 400*time.Millisecond {
		t.Fatalf("adaptive stagger saved only %v (fast=%v plain=%v), want about 1.3 s", plain-fast, fast, plain)
	}
}

func TestTransportAdaptiveTimeoutUsesEMA(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	l := startListener(t, reg, nil)
	good := memoryEndpoint(l)
	deadPort, _ := blackholeUDP(t)
	dead := transportiface.Endpoint{Address: "127.0.0.1", Port: deadPort, Fingerprint: good.Fingerprint}

	mem := netmemory.Open("")
	// 4x the 500 ms EMA is 2 s, below the 6 s floor: the attempt budget
	// becomes 6 s instead of the 30 s configured on the transport.
	mem.RecordSuccess("slowattempt", endpointKeyOf(dead), 500*time.Millisecond)
	tr := &Transport{
		Dial:            DialConfig{IncludeLoopback: true, MTU: 1100, AuthTimeout: 3 * time.Second},
		AttemptTimeout:  30 * time.Second,
		EndpointStagger: -1,
		Memory:          mem,
		NetworkKey:      "slowattempt",
	}
	if d := mem.AttemptTimeout("slowattempt", endpointKeyOf(dead), tr.AttemptTimeout); d != netmemory.MinAttemptTimeout {
		t.Fatalf("attempt timeout = %v, want %v", d, netmemory.MinAttemptTimeout)
	}
	// A 12 s budget proves the 30 s base was shortened: without the adaptive
	// timeout the first endpoint alone would outlast the context.
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	start := time.Now()
	sess, err := tr.Connect(ctx, memorySessionConfig(dead, good))
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer sess.Close()
	if elapsed := time.Since(start); elapsed > 11*time.Second {
		t.Fatalf("connect took %v, want the shortened attempt timeout", elapsed)
	}
}
