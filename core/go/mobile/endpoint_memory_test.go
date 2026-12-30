package mobile

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/netmemory"
	"github.com/upn-network/upn/core/go/internal/netpolicy"
	"github.com/upn-network/upn/core/go/internal/transportiface"
	"github.com/upn-network/upn/core/go/internal/webrtc"
)

// dropProbePlane is the echo data plane with the in-tunnel probe swallowed:
// the session authenticates, but the ICMP echo the client sends to the
// gateway is never answered, so the client's data-plane probe times out.
type dropProbePlane struct{ *echoDataPlane }

func (d *dropProbePlane) InjectClientPacket(ip [4]byte, pkt []byte) {
	if len(pkt) >= 28 && pkt[9] == 1 && pkt[20] == 8 {
		return
	}
	d.echoDataPlane.InjectClientPacket(ip, pkt)
}

// startListenerWithPlane is startListener with a custom data plane.
func startListenerWithPlane(t *testing.T, clientID, token string, plane webrtc.DataPlane) *webrtc.Listener {
	t.Helper()
	policy, err := netpolicy.New(true, nil)
	if err != nil {
		t.Fatalf("netpolicy.New: %v", err)
	}
	reg := webrtc.NewRegistry()
	reg.Set(clientID, webrtc.CredentialKey(token), false)
	l, err := webrtc.Listen(webrtc.ListenerConfig{
		Addr:            "127.0.0.1:0",
		Registry:        reg,
		MTU:             1100,
		IncludeLoopback: true,
		AuthTimeout:     5 * time.Second,
		DataPlane:       plane,
		Streams:         webrtc.NewStreamDialer(policy, 1100-40),
		Resolver:        fakeResolver{},
		ResumeGrace:     30 * time.Second,
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// endpointProfileJSON builds a signed upn://v2 profile pointing at eps and
// returns the canonical profile JSON Connect takes.
func endpointProfileJSON(t *testing.T, eps []config.WebRTCEndpoint) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	payload := config.V2ProfilePayload{
		ProtocolVersion: config.ProtocolVersionV2,
		ProfileID:       "v2-android-profile",
		ProfileName:     "Android lab",
		IssuedAt:        now.Add(-time.Hour).Unix(),
		ExpiresAt:       now.Add(24 * time.Hour).Unix(),
		ServerEndpoints: eps,
		ClientCredentials: config.V2ClientCredentials{
			ClientID:  "alice",
			AuthToken: testToken,
		},
		MTU:           1100,
		RoutingPolicy: config.RoutingPolicy{FullTunnel: true},
		DNSDefaults:   config.DNSDefaults{Mode: "auto"},
		VPNAddresses:  config.VPNAddresses{IPv4CIDR: "10.88.0.0/24"},
	}
	if err := config.SignV2Profile(&payload, priv); err != nil {
		t.Fatalf("sign v2 profile: %v", err)
	}
	uri, err := config.EncryptProfileV2(payload, "pw")
	if err != nil {
		t.Fatalf("encrypt v2 profile: %v", err)
	}
	return profileJSON(t, uri, "pw")
}

func listenerEndpointOf(l *webrtc.Listener) config.WebRTCEndpoint {
	ep := l.Endpoint()
	return config.WebRTCEndpoint{
		Transport:       config.V2TransportDirect,
		Address:         ep.Addr,
		Port:            ep.Port,
		DTLSFingerprint: ep.Fingerprint,
	}
}

func listenerKeyOf(l *webrtc.Listener) string {
	ep := l.Endpoint()
	return net.JoinHostPort(ep.Addr, strconv.Itoa(ep.Port))
}

// memoryConfig is the Android config with endpoint memory on a temp file and
// a fixed network key.
func memoryConfig(t *testing.T, path string) *Config {
	t.Helper()
	t.Setenv(netmemory.OffEnv, "")
	cfg := testConfig(&fdRecorder{}, &eventRecorder{}, nil)
	cfg.MemoryPath = path
	cfg.NetworkKey = "testnet"
	cfg.probeTimeout = 900
	return cfg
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

// TestConnectFallsBackFromProbeFailureAndLearnsEndpoint: the first endpoint
// authenticates but never answers the in-tunnel probe. Connect must fall back
// to the second endpoint, record the failure (with cooldown) and the success
// in the per-network memory, persist it, and report it in Stats.
func TestConnectFallsBackFromProbeFailureAndLearnsEndpoint(t *testing.T) {
	silent := startListenerWithPlane(t, "alice", testToken, &dropProbePlane{newEchoDataPlane()})
	good := startListener(t, "alice", testToken)
	pj := endpointProfileJSON(t, []config.WebRTCEndpoint{listenerEndpointOf(silent), listenerEndpointOf(good)})
	memPath := filepath.Join(t.TempDir(), "endpoint-memory.json")
	cfg := memoryConfig(t, memPath)
	events := &eventRecorder{}
	cfg.Events = events

	s, err := Connect(pj, cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer s.Close()
	if !events.saw(StateDataPlaneOperational, transportiface.StageDataPlaneOperational) {
		t.Fatalf("no data_plane_operational event: %+v", events.all())
	}
	info := s.Info()
	if !strings.Contains(info, listenerKeyOf(good)) {
		t.Fatalf("connected endpoint info = %s, want the endpoint that answered the probe (%s)", info, listenerKeyOf(good))
	}

	var st statsPayload
	if err := json.Unmarshal([]byte(s.Stats()), &st); err != nil {
		t.Fatalf("Stats JSON: %v", err)
	}
	if st.EndpointMemory == nil {
		t.Fatalf("stats has no endpoint_memory: %s", s.Stats())
	}
	if st.EndpointMemory.Network != "testnet" {
		t.Fatalf("memory network = %q, want testnet", st.EndpointMemory.Network)
	}
	bad := candidateByKey(t, *st.EndpointMemory, listenerKeyOf(silent))
	if bad.Fail < 1 || !bad.Cooling {
		t.Fatalf("silent endpoint = %+v, want a recorded failure with a cooldown", bad)
	}
	winner := candidateByKey(t, *st.EndpointMemory, listenerKeyOf(good))
	if winner.OK < 1 || winner.SuccessRate <= 0 {
		t.Fatalf("good endpoint = %+v, want a recorded success", winner)
	}
	if st.EndpointMemory.LastWinner != listenerKeyOf(good) {
		t.Fatalf("last winner = %q, want %q", st.EndpointMemory.LastWinner, listenerKeyOf(good))
	}

	// Persisted: a second memory opened from the same file has the same
	// learning for this network, and the learned order tries the working
	// endpoint first.
	reopened := netmemory.Open(memPath)
	sum := reopened.Summary("testnet")
	if candidateByKey(t, sum, listenerKeyOf(silent)).Fail < 1 {
		t.Fatalf("persisted summary lost the failure: %+v", sum)
	}
	if order := reopened.Order("testnet", []string{listenerKeyOf(silent), listenerKeyOf(good)}, ""); order[0] != listenerKeyOf(good) {
		t.Fatalf("order after learning = %v, want the good endpoint first", order)
	}
}

// TestConfigEndpointLockPersistsAndLimits: an EndpointLock in the Config is
// persisted in the memory file and only the locked endpoint is tried, even
// though the memory would prefer the other endpoint.
func TestConfigEndpointLockPersistsAndLimits(t *testing.T) {
	preferred := startListener(t, "alice", testToken)
	locked := startListener(t, "alice", testToken)
	pj := endpointProfileJSON(t, []config.WebRTCEndpoint{listenerEndpointOf(preferred), listenerEndpointOf(locked)})
	memPath := filepath.Join(t.TempDir(), "endpoint-memory.json")
	// Seed the memory so automatic ordering would pick "preferred".
	seed := netmemory.Open(memPath)
	seed.RecordSuccess("testnet", listenerKeyOf(preferred), 15*time.Millisecond)

	cfg := memoryConfig(t, memPath)
	cfg.EndpointLock = " " + strconv.Itoa(locked.Endpoint().Port) + " "
	s, err := Connect(pj, cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer s.Close()
	if info := s.Info(); !strings.Contains(info, listenerKeyOf(locked)) {
		t.Fatalf("connected endpoint info = %s, want the locked endpoint %s", info, listenerKeyOf(locked))
	}
	var st statsPayload
	if err := json.Unmarshal([]byte(s.Stats()), &st); err != nil {
		t.Fatal(err)
	}
	if st.EndpointMemory == nil || st.EndpointMemory.Lock != strconv.Itoa(locked.Endpoint().Port) {
		t.Fatalf("stats endpoint_memory = %+v, want lock %d", st.EndpointMemory, locked.Endpoint().Port)
	}
	if got := netmemory.Open(memPath).Summary("testnet").Lock; got != strconv.Itoa(locked.Endpoint().Port) {
		t.Fatalf("persisted lock = %q, want %d", got, locked.Endpoint().Port)
	}
	// The locked-away endpoint was never tried (no failure recorded for it).
	if cand := candidateByKey(t, netmemory.Open(memPath).Summary("testnet"), listenerKeyOf(preferred)); cand.Fail != 0 {
		t.Fatalf("locked-away endpoint was tried: %+v", cand)
	}
}

// TestConfigUnknownEndpointLockFallsBackToAutomatic: a lock that matches no
// endpoint of the profile is ignored and the learned order is used.
func TestConfigUnknownEndpointLockFallsBackToAutomatic(t *testing.T) {
	preferred := startListener(t, "alice", testToken)
	other := startListener(t, "alice", testToken)
	pj := endpointProfileJSON(t, []config.WebRTCEndpoint{listenerEndpointOf(other), listenerEndpointOf(preferred)})
	memPath := filepath.Join(t.TempDir(), "endpoint-memory.json")
	netmemory.Open(memPath).RecordSuccess("testnet", listenerKeyOf(preferred), 15*time.Millisecond)

	cfg := memoryConfig(t, memPath)
	cfg.EndpointLock = "59999"
	s, err := Connect(pj, cfg)
	if err != nil {
		t.Fatalf("Connect with unmatched lock: %v", err)
	}
	defer s.Close()
	if info := s.Info(); !strings.Contains(info, listenerKeyOf(preferred)) {
		t.Fatalf("connected endpoint info = %s, want the learned preferred endpoint %s", info, listenerKeyOf(preferred))
	}
}

// TestConnectWithoutMemoryPathHasNoEndpointMemory: with MemoryPath empty the
// session learns nothing and Stats has no endpoint_memory block.
func TestConnectWithoutMemoryPathHasNoEndpointMemory(t *testing.T) {
	l := startListener(t, "alice", testToken)
	pj := profileJSON(t, profileURI(t, l, "alice", testToken, "pw"), "pw")
	cfg := testConfig(&fdRecorder{}, &eventRecorder{}, nil)
	s, err := Connect(pj, cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer s.Close()
	var st statsPayload
	if err := json.Unmarshal([]byte(s.Stats()), &st); err != nil {
		t.Fatal(err)
	}
	if st.EndpointMemory != nil {
		t.Fatalf("endpoint_memory = %+v, want nil without a MemoryPath", st.EndpointMemory)
	}
	if strings.Contains(s.Stats(), "endpoint_memory") {
		t.Fatalf("stats JSON mentions endpoint_memory without a memory: %s", s.Stats())
	}
}

// TestConnectDerivesNetworkKeyWhenMissing: without an explicit NetworkKey the
// bucket is derived from the interface name and local IPv4 address
// (netmemory.MobileKey), the same key the Android app builds.
func TestConnectDerivesNetworkKeyWhenMissing(t *testing.T) {
	l := startListener(t, "alice", testToken)
	pj := profileJSON(t, profileURI(t, l, "alice", testToken, "pw"), "pw")
	memPath := filepath.Join(t.TempDir(), "endpoint-memory.json")
	cfg := memoryConfig(t, memPath)
	cfg.NetworkKey = ""
	cfg.InterfaceName = "lo"
	cfg.LocalIP = "127.0.0.1"
	wantKey := netmemory.MobileKey("lo", "", "127.0.0.1")
	if wantKey != "lo.127.0.0.0/24" {
		t.Fatalf("MobileKey(lo, 127.0.0.1) = %q", wantKey)
	}
	s, err := Connect(pj, cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer s.Close()
	var st statsPayload
	if err := json.Unmarshal([]byte(s.Stats()), &st); err != nil {
		t.Fatal(err)
	}
	if st.EndpointMemory == nil || st.EndpointMemory.Network != wantKey {
		t.Fatalf("endpoint_memory = %+v, want network %q", st.EndpointMemory, wantKey)
	}
	if cand := candidateByKey(t, netmemory.Open(memPath).Summary(wantKey), listenerKeyOf(l)); cand.OK < 1 {
		t.Fatalf("derived bucket has no success for the endpoint: %+v", cand)
	}
}

// TestRedialOnNetworkSwitchesBucket: RedialOnNetwork switches the memory
// bucket to the new network and signals the watcher to redial; an empty key
// keeps the current bucket.
func TestRedialOnNetworkSwitchesBucket(t *testing.T) {
	mem := netmemory.Open(filepath.Join(t.TempDir(), "endpoint-memory.json"))
	s := &Session{memory: mem, networkKey: "netA", redial: make(chan struct{}, 1)}
	if err := s.RedialOnNetwork("192.168.1.20", "wlan0", 3, 1500, "wlan0:192.168.1.1"); err != nil {
		t.Fatalf("RedialOnNetwork: %v", err)
	}
	s.mu.Lock()
	got := s.networkKey
	li := s.localInterface
	s.mu.Unlock()
	if got != "wlan0:192.168.1.1" {
		t.Fatalf("networkKey = %q, want wlan0:192.168.1.1", got)
	}
	if li == nil || li.Name != "wlan0" || li.IPv4 != "192.168.1.20" || li.Index != 3 {
		t.Fatalf("localInterface = %+v", li)
	}
	select {
	case <-s.redial:
	default:
		t.Fatal("RedialOnNetwork did not signal a redial")
	}
	// An empty key keeps the bucket.
	if err := s.RedialOnNetwork("10.1.2.3", "rmnet0", 5, 1500, "  "); err != nil {
		t.Fatalf("RedialOnNetwork(empty): %v", err)
	}
	s.mu.Lock()
	got = s.networkKey
	s.mu.Unlock()
	if got != "wlan0:192.168.1.1" {
		t.Fatalf("networkKey after empty key = %q, want unchanged", got)
	}
	if _, ok := <-s.redial; !ok {
		t.Fatal("redial channel closed")
	}
}

// TestConfigClearsPersistedEndpointLock: an empty (or "auto") EndpointLock in
// the Android config must clear a lock persisted by an earlier session, so the
// user can always return to automatic endpoint ordering.
func TestConfigClearsPersistedEndpointLock(t *testing.T) {
	preferred := startListener(t, "alice", testToken)
	other := startListener(t, "alice", testToken)
	pj := endpointProfileJSON(t, []config.WebRTCEndpoint{listenerEndpointOf(other), listenerEndpointOf(preferred)})
	memPath := filepath.Join(t.TempDir(), "endpoint-memory.json")
	seed := netmemory.Open(memPath)
	if err := seed.SetLock(strconv.Itoa(other.Endpoint().Port)); err != nil {
		t.Fatalf("seed SetLock: %v", err)
	}
	seed.RecordSuccess("testnet", listenerKeyOf(preferred), 15*time.Millisecond)

	cfg := memoryConfig(t, memPath)
	cfg.EndpointLock = "" // the user cleared the "Endpoint lock" field
	s, err := Connect(pj, cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer s.Close()
	if got := netmemory.Open(memPath).Summary("testnet").Lock; got != "" {
		t.Fatalf("persisted lock after clearing on Android = %q, want empty", got)
	}
	if info := s.Info(); !strings.Contains(info, listenerKeyOf(preferred)) {
		t.Fatalf("connected endpoint info = %s, want the learned preferred endpoint %s", info, listenerKeyOf(preferred))
	}
	// "auto" clears it the same way.
	cfg2 := memoryConfig(t, memPath)
	cfg2.EndpointLock = "auto"
	s2, err := Connect(pj, cfg2)
	if err != nil {
		t.Fatalf("Connect(auto): %v", err)
	}
	defer s2.Close()
	if got := netmemory.Open(memPath).Summary("testnet").Lock; got != "" {
		t.Fatalf("persisted lock after auto on Android = %q, want empty", got)
	}
}

// TestConfigLockedEndpointProbeFailureDoesNotFallBack: the locked endpoint
// authenticates but never answers the in-tunnel probe; Connect must fail with
// probe_failed instead of silently falling back to the other endpoint.
func TestConfigLockedEndpointProbeFailureDoesNotFallBack(t *testing.T) {
	good := startListener(t, "alice", testToken)
	silent := startListenerWithPlane(t, "alice", testToken, &dropProbePlane{newEchoDataPlane()})
	pj := endpointProfileJSON(t, []config.WebRTCEndpoint{listenerEndpointOf(good), listenerEndpointOf(silent)})
	memPath := filepath.Join(t.TempDir(), "endpoint-memory.json")
	cfg := memoryConfig(t, memPath)
	cfg.EndpointLock = strconv.Itoa(silent.Endpoint().Port)
	events := &eventRecorder{}
	cfg.Events = events
	if s, err := Connect(pj, cfg); err == nil {
		_ = s.Close()
		t.Fatal("Connect succeeded on the unlocked endpoint while the lock named the silent one")
	}
	if events.saw(StateDataPlaneOperational, "") {
		t.Fatalf("data_plane_operational was reported while the lock named a silent endpoint: %+v", events.all())
	}
	sum := netmemory.Open(memPath).Summary("testnet")
	if sum.Lock != strconv.Itoa(silent.Endpoint().Port) {
		t.Fatalf("lock = %q, want it kept at the locked port %d", sum.Lock, silent.Endpoint().Port)
	}
	for _, cand := range sum.Candidates {
		if cand.Candidate == listenerKeyOf(good) {
			t.Fatalf("locked-away endpoint was tried: %+v", cand)
		}
	}
}
