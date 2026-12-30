package controller

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/netmemory"
	"github.com/upn-network/upn/core/go/internal/webrtc"
)

// v2ProfileWithEndpoints builds a signed upn://v2 profile pointing at the
// given endpoints (the same shape as v2ProfileForListener).
func v2ProfileWithEndpoints(t *testing.T, eps []config.WebRTCEndpoint) config.CanonicalProfile {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	payload := config.V2ProfilePayload{
		ProtocolVersion: config.ProtocolVersionV2,
		ProfileID:       "v2-profile",
		ProfileName:     "WebRTC lab",
		IssuedAt:        now.Add(-time.Hour).Unix(),
		ExpiresAt:       now.Add(24 * time.Hour).Unix(),
		ServerEndpoints: eps,
		ClientCredentials: config.V2ClientCredentials{
			ClientID:  "alice",
			AuthToken: ctrlV2Token,
		},
		MTU:           1100,
		RoutingPolicy: config.RoutingPolicy{FullTunnel: true},
		DNSDefaults:   config.DNSDefaults{Mode: "auto"},
		VPNAddresses:  config.VPNAddresses{IPv4CIDR: "10.88.0.0/24"},
	}
	if err := config.SignV2Profile(&payload, priv); err != nil {
		t.Fatalf("sign v2 profile: %v", err)
	}
	p, err := config.ProfileFromV2(payload)
	if err != nil {
		t.Fatalf("ProfileFromV2: %v", err)
	}
	return *p
}

func listenerEndpoint(l *webrtc.Listener) config.WebRTCEndpoint {
	ep := l.Endpoint()
	return config.WebRTCEndpoint{
		Transport:       config.V2TransportDirect,
		Address:         ep.Addr,
		Port:            ep.Port,
		DTLSFingerprint: ep.Fingerprint,
	}
}

func listenerEndpointKey(l *webrtc.Listener) string {
	ep := l.Endpoint()
	return net.JoinHostPort(ep.Addr, strconv.Itoa(ep.Port))
}

// blackholeControllerUDP binds a UDP socket that swallows every datagram: a
// server endpoint whose packets are dropped.
func blackholeControllerUDP(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("blackhole socket: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

// newMemoryController builds a controller with endpoint memory enabled on a
// temp file, a fixed network key and a transport that never races endpoints
// (stagger 30 s) so each test controls which endpoint is tried.
func newMemoryController(t *testing.T, eps []config.WebRTCEndpoint) (*Controller, config.CanonicalProfile) {
	t.Helper()
	t.Setenv(netmemory.PathEnv, filepath.Join(t.TempDir(), "endpoint-memory.json"))
	t.Setenv(netmemory.NetworkKeyEnv, "testnet")
	t.Setenv(netmemory.LockEnv, "")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	c := NewController()
	if c.memory == nil {
		t.Fatal("controller has no endpoint memory")
	}
	if err := c.SetTransport(TransportWebRTC); err != nil {
		t.Fatalf("SetTransport(webrtc): %v", err)
	}
	c.SetWebRTCTransport(&webrtc.Transport{
		Dial: webrtc.DialConfig{
			IncludeLoopback: true,
			Timeouts:        webrtc.Timeouts{Keepalive: 2 * time.Second, Disconnected: 3 * time.Second, Failed: 4 * time.Second},
		},
		AttemptTimeout:  3 * time.Second,
		EndpointStagger: 30 * time.Second,
	})
	c.SetProbeTimeout(1200 * time.Millisecond)
	p := v2ProfileWithEndpoints(t, eps)
	if _, err := c.Profiles().Import(p); err != nil {
		t.Fatalf("import v2 profile: %v", err)
	}
	return c, p
}

func candidateByKey(t *testing.T, s netmemory.Summary, key string) netmemory.CandidateSummary {
	t.Helper()
	for _, c := range s.Candidates {
		if c.Candidate == key {
			return c
		}
	}
	t.Fatalf("candidate %q not in summary %+v", key, s)
	return netmemory.CandidateSummary{}
}

func TestProbeFailureFallsBackToNextEndpointAndRecordsFailure(t *testing.T) {
	// The first endpoint authenticates but its data plane never answers the
	// in-tunnel probe; the second one answers. The connect must fall back to
	// the second endpoint and record the first as failing on this network.
	silent := startWebRTCListener(t, newPongDataPlane(false))
	good := startWebRTCListener(t, newPongDataPlane(true))
	c, p := newMemoryController(t, []config.WebRTCEndpoint{listenerEndpoint(silent), listenerEndpoint(good)})

	if err := c.Connect(p.ProfileID); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	st := waitStateWithin(t, c, StateDataPlaneOperational, 15*time.Second)
	if want := listenerEndpointKey(good); st.Endpoint != want {
		t.Fatalf("connected endpoint = %q, want %q (the endpoint that passed the probe)", st.Endpoint, want)
	}

	s := c.EndpointMemory()
	if s.Network != "testnet" {
		t.Fatalf("memory network = %q, want testnet", s.Network)
	}
	bad := candidateByKey(t, s, listenerEndpointKey(silent))
	if bad.Fail < 1 || !bad.Cooling {
		t.Fatalf("silent endpoint = %+v, want a recorded failure with a cooldown", bad)
	}
	winner := candidateByKey(t, s, listenerEndpointKey(good))
	if winner.OK < 1 || winner.SuccessRate <= 0 {
		t.Fatalf("good endpoint = %+v, want a recorded success", winner)
	}
	if s.LastWinner != listenerEndpointKey(good) {
		t.Fatalf("last winner = %q, want %q", s.LastWinner, listenerEndpointKey(good))
	}

	// The learned order now tries the working endpoint first.
	if order := c.memory.Order("testnet", []string{listenerEndpointKey(silent), listenerEndpointKey(good)}, ""); order[0] != listenerEndpointKey(good) {
		t.Fatalf("order after learning = %v, want the good endpoint first", order)
	}

	// get_stats carries the same summary.
	if stats := c.Stats(); stats.EndpointMemory == nil || len(stats.EndpointMemory.Candidates) != 2 {
		t.Fatalf("Stats().EndpointMemory = %+v, want 2 candidates", stats.EndpointMemory)
	}
	_ = c.Disconnect()
}

func TestProbeFailureOnAllEndpointsRecordsEachAndReportsProbeFailed(t *testing.T) {
	deadA := startWebRTCListener(t, newPongDataPlane(false))
	deadB := startWebRTCListener(t, newPongDataPlane(false))
	c, p := newMemoryController(t, []config.WebRTCEndpoint{listenerEndpoint(deadA), listenerEndpoint(deadB)})

	if err := c.Connect(p.ProfileID); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	st := waitStateWithin(t, c, StateError, 20*time.Second)
	if st.Stage != StageProbeFailed {
		t.Fatalf("failure stage = %q, want %q", st.Stage, StageProbeFailed)
	}
	if !strings.Contains(st.LastError, "probe") {
		t.Fatalf("last error = %q, want a probe failure", st.LastError)
	}
	s := c.EndpointMemory()
	if len(s.Candidates) != 2 {
		t.Fatalf("candidates = %+v, want both endpoints recorded", s.Candidates)
	}
	for _, key := range []string{listenerEndpointKey(deadA), listenerEndpointKey(deadB)} {
		if cand := candidateByKey(t, s, key); cand.Fail < 1 {
			t.Fatalf("endpoint %s = %+v, want a recorded failure", key, cand)
		}
	}
}

func TestControllerSetEndpointLockPersistsAndClears(t *testing.T) {
	l := startWebRTCListener(t, newPongDataPlane(true))
	c, _ := newMemoryController(t, []config.WebRTCEndpoint{listenerEndpoint(l)})

	if err := c.SetEndpointLock(" 8443 "); err != nil {
		t.Fatalf("SetEndpointLock(8443): %v", err)
	}
	if got := c.EndpointMemory().Lock; got != "8443" {
		t.Fatalf("summary lock = %q, want 8443", got)
	}
	// Persisted: a second memory opened from the same file sees the lock.
	if got := netmemory.Open(netmemory.DefaultPath()).Summary("testnet").Lock; got != "8443" {
		t.Fatalf("persisted lock = %q, want 8443", got)
	}
	// An invalid lock is rejected and changes nothing.
	if err := c.SetEndpointLock("8443 8443"); err == nil {
		t.Fatal("SetEndpointLock with whitespace succeeded, want an error")
	}
	if got := c.EndpointMemory().Lock; got != "8443" {
		t.Fatalf("lock after rejected value = %q, want 8443", got)
	}
	// "auto" clears it, on disk too.
	if err := c.SetEndpointLock("auto"); err != nil {
		t.Fatalf("SetEndpointLock(auto): %v", err)
	}
	if got := c.EndpointMemory().Lock; got != "" {
		t.Fatalf("lock after auto = %q, want empty", got)
	}
	if got := netmemory.Open(netmemory.DefaultPath()).Summary("testnet").Lock; got != "" {
		t.Fatalf("persisted lock after auto = %q, want empty", got)
	}
}

func TestControllerEndpointLockIsStrict(t *testing.T) {
	good := startWebRTCListener(t, newPongDataPlane(true))
	other := startWebRTCListener(t, newPongDataPlane(true))
	c, p := newMemoryController(t, []config.WebRTCEndpoint{listenerEndpoint(other), listenerEndpoint(good)})

	// The memory prefers "other"; the lock names "good". Only the locked
	// endpoint may be tried.
	c.memory.RecordSuccess("testnet", listenerEndpointKey(other), 20*time.Millisecond)
	goodPort := strconv.Itoa(good.Endpoint().Port)
	if err := c.SetEndpointLock(goodPort); err != nil {
		t.Fatalf("SetEndpointLock: %v", err)
	}
	if err := c.Connect(p.ProfileID); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	st := waitStateWithin(t, c, StateDataPlaneOperational, 10*time.Second)
	if want := listenerEndpointKey(good); st.Endpoint != want {
		t.Fatalf("connected endpoint = %q, want the locked endpoint %q", st.Endpoint, want)
	}
	_ = c.Disconnect()

	// Now lock a dead endpoint: the connect must fail instead of falling back
	// to the healthy endpoint of the profile.
	c2, p2 := newMemoryController(t, []config.WebRTCEndpoint{
		listenerEndpoint(good),
		{
			Transport:       config.V2TransportDirect,
			Address:         "127.0.0.1",
			Port:            blackholeControllerUDP(t),
			DTLSFingerprint: good.Endpoint().Fingerprint,
		},
	})
	deadPort := strconv.Itoa(p2.WebRTC.Endpoints[1].Port)
	// Short attempt budget: the controller walks the credential slots on a
	// session failure, and each attempt against a dead port costs a timeout.
	c2.SetWebRTCTransport(&webrtc.Transport{
		Dial: webrtc.DialConfig{
			IncludeLoopback: true,
			Timeouts:        webrtc.Timeouts{Keepalive: 2 * time.Second, Disconnected: 3 * time.Second, Failed: 4 * time.Second},
		},
		AttemptTimeout:  time.Second,
		EndpointStagger: 30 * time.Second,
	})
	if err := c2.SetEndpointLock(deadPort); err != nil {
		t.Fatalf("SetEndpointLock(dead): %v", err)
	}
	if err := c2.Connect(p2.ProfileID); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	st2 := waitStateWithin(t, c2, StateError, 15*time.Second)
	if st2.Stage != StageSessionFailed {
		t.Fatalf("failure stage = %q, want %q (no fallback to the unlocked endpoint)", st2.Stage, StageSessionFailed)
	}
	for _, cand := range c2.EndpointMemory().Candidates {
		if cand.Candidate == listenerEndpointKey(good) {
			t.Fatalf("locked-away endpoint was tried: %+v", cand)
		}
	}
}

// TestControllerLockedEndpointProbeFailureDoesNotFallBack: when the locked
// endpoint authenticates but fails the in-tunnel probe, the strict lock must
// not be bypassed: the connect fails with probe_failed and the healthy
// endpoint of the profile is never tried.
func TestControllerLockedEndpointProbeFailureDoesNotFallBack(t *testing.T) {
	good := startWebRTCListener(t, newPongDataPlane(true))
	silent := startWebRTCListener(t, newPongDataPlane(false))
	c, p := newMemoryController(t, []config.WebRTCEndpoint{listenerEndpoint(good), listenerEndpoint(silent)})
	if err := c.SetEndpointLock(strconv.Itoa(silent.Endpoint().Port)); err != nil {
		t.Fatalf("SetEndpointLock: %v", err)
	}
	if err := c.Connect(p.ProfileID); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	st := waitStateWithin(t, c, StateError, 20*time.Second)
	if st.Stage != StageProbeFailed {
		t.Fatalf("failure stage = %q, want %q (last_error=%q)", st.Stage, StageProbeFailed, st.LastError)
	}
	if strings.Contains(st.Endpoint, listenerEndpointKey(good)) {
		t.Fatalf("connected to the unlocked endpoint %q", st.Endpoint)
	}
	s := c.EndpointMemory()
	if cand := candidateByKey(t, s, listenerEndpointKey(silent)); cand.Fail < 1 {
		t.Fatalf("locked endpoint = %+v, want a recorded probe failure", cand)
	}
	for _, cand := range s.Candidates {
		if cand.Candidate == listenerEndpointKey(good) {
			t.Fatalf("locked-away endpoint was tried: %+v", cand)
		}
	}
	// Clearing the lock (as the UI does) returns to automatic ordering and
	// the probe-failure learning now prefers the healthy endpoint.
	if err := c.SetEndpointLock(""); err != nil {
		t.Fatalf("SetEndpointLock(clear): %v", err)
	}
	if err := c.Connect(p.ProfileID); err != nil {
		t.Fatalf("Connect after clearing lock: %v", err)
	}
	st2 := waitStateWithin(t, c, StateDataPlaneOperational, 20*time.Second)
	if want := listenerEndpointKey(good); st2.Endpoint != want {
		t.Fatalf("connected endpoint after clearing lock = %q, want %q", st2.Endpoint, want)
	}
	_ = c.Disconnect()
}
