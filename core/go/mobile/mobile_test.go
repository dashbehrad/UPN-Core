package mobile

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/netpolicy"
	"github.com/upn-network/upn/core/go/internal/transportiface"
	"github.com/upn-network/upn/core/go/internal/webrtc"
)

const testToken = "0123456789abcdef0123456789abcdef0123456789abcdef"

// ---------------------------------------------------------------------------
// in-memory server data plane (same behaviour as the controller's pong plane,
// plus echo of non-ICMP packets so SendTun/OnTunPacket can be tested)

type echoDataPlane struct {
	mu       sync.Mutex
	reserved map[[4]byte]bool
	attached map[[4]byte]func([]byte)
	next     byte
}

func newEchoDataPlane() *echoDataPlane {
	return &echoDataPlane{reserved: make(map[[4]byte]bool), attached: make(map[[4]byte]func([]byte)), next: 10}
}

func (d *echoDataPlane) Reserve() ([4]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i := 0; i < 200; i++ {
		ip := [4]byte{10, 88, 0, d.next}
		d.next++
		if d.next >= 250 {
			d.next = 10
		}
		if !d.reserved[ip] {
			d.reserved[ip] = true
			return ip, nil
		}
	}
	return [4]byte{}, fmt.Errorf("pool exhausted")
}

func (d *echoDataPlane) Release(ip [4]byte) {
	d.mu.Lock()
	delete(d.reserved, ip)
	d.mu.Unlock()
}

func (d *echoDataPlane) AttachClientKeepLease(ip [4]byte, deliver func([]byte)) func() {
	d.mu.Lock()
	d.attached[ip] = deliver
	d.mu.Unlock()
	return func() {
		d.mu.Lock()
		if d.attached[ip] != nil {
			delete(d.attached, ip)
		}
		d.mu.Unlock()
	}
}

func (d *echoDataPlane) InjectClientPacket(ip [4]byte, pkt []byte) {
	d.mu.Lock()
	deliver := d.attached[ip]
	d.mu.Unlock()
	if deliver == nil || len(pkt) < 20 || pkt[0]>>4 != 4 {
		return
	}
	// ICMP echo request to the gateway: answer with an echo reply (the probe).
	if len(pkt) >= 28 && pkt[9] == 1 && pkt[20] == 8 {
		gw := [4]byte{ip[0], ip[1], ip[2], 1}
		if bytes.Equal(pkt[16:20], gw[:]) {
			ihl := int(pkt[0]&0x0f) * 4
			icmp := append([]byte(nil), pkt[ihl:]...)
			icmp[0] = 0
			icmp[1] = 0
			binary.BigEndian.PutUint16(icmp[2:4], 0)
			binary.BigEndian.PutUint16(icmp[2:4], ipChecksum(icmp))
			out := make([]byte, 20+len(icmp))
			out[0] = 0x45
			binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
			binary.BigEndian.PutUint16(out[4:6], binary.BigEndian.Uint16(pkt[4:6]))
			out[8] = 64
			out[9] = 1
			copy(out[12:16], pkt[16:20])
			copy(out[16:20], pkt[12:16])
			binary.BigEndian.PutUint16(out[10:12], ipChecksum(out[:20]))
			copy(out[20:], icmp)
			go deliver(out)
			return
		}
	}
	// Anything else is echoed back unchanged (SendTun -> OnTunPacket test).
	go deliver(append([]byte(nil), pkt...))
}

func (d *echoDataPlane) Info() (int, string) { return 1100, "10.88.0.1" }

func ipChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// fakeResolver answers every query with one A record.
type fakeResolver struct{}

func (fakeResolver) Resolve(_ context.Context, name string, qtype uint16) (webrtc.DNSReply, error) {
	return webrtc.DNSReply{Answers: []webrtc.DNSRecord{{Name: name, Type: qtype, TTL: 1, Data: "192.0.2.1"}}}, nil
}

// startListener starts an in-process WebRTC listener with the echo data plane,
// a stream dialer that allows private targets and a fake DNS resolver.
func startListener(t *testing.T, clientID, token string) *webrtc.Listener {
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
		DataPlane:       newEchoDataPlane(),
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

// profileURI builds a signed, encrypted upn://v2 profile pointing at l.
func profileURI(t *testing.T, l *webrtc.Listener, clientID, token, password string) string {
	t.Helper()
	ep := l.Endpoint()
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
		ServerEndpoints: []config.WebRTCEndpoint{{
			Transport:       config.V2TransportDirect,
			Address:         ep.Addr,
			Port:            ep.Port,
			DTLSFingerprint: ep.Fingerprint,
		}},
		ClientCredentials: config.V2ClientCredentials{ClientID: clientID, AuthToken: token},
		MTU:               1100,
		RoutingPolicy:     config.RoutingPolicy{FullTunnel: true},
		DNSDefaults:       config.DNSDefaults{Mode: "auto"},
		VPNAddresses:      config.VPNAddresses{IPv4CIDR: "10.88.0.0/24"},
	}
	if err := config.SignV2Profile(&payload, priv); err != nil {
		t.Fatalf("sign v2 profile: %v", err)
	}
	uri, err := config.EncryptProfileV2(payload, password)
	if err != nil {
		t.Fatalf("encrypt v2 profile: %v", err)
	}
	return uri
}

// profileJSON imports uri through ImportProfile and returns the stored
// canonical profile JSON (what the Android app persists).
func profileJSON(t *testing.T, uri, password string) string {
	t.Helper()
	out, err := ImportProfile(uri, password)
	if err != nil {
		t.Fatalf("ImportProfile: %v", err)
	}
	var sum struct {
		ProfileID   string `json:"profile_id"`
		MTU         int    `json:"mtu"`
		ProfileJSON string `json:"profile_json"`
	}
	if err := json.Unmarshal([]byte(out), &sum); err != nil {
		t.Fatalf("summary JSON: %v", err)
	}
	if sum.ProfileID != "v2-android-profile" || sum.MTU != 1100 || sum.ProfileJSON == "" {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	return sum.ProfileJSON
}

// ---------------------------------------------------------------------------
// recorders

type stateEvent struct{ state, stage, detail string }

type eventRecorder struct {
	mu     sync.Mutex
	events []stateEvent
}

func (r *eventRecorder) OnState(state, stage, detail string) {
	r.mu.Lock()
	r.events = append(r.events, stateEvent{state, stage, detail})
	r.mu.Unlock()
}

func (r *eventRecorder) all() []stateEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]stateEvent(nil), r.events...)
}

func (r *eventRecorder) saw(state, stage string) bool {
	for _, e := range r.all() {
		if e.state == state && (stage == "" || e.stage == stage) {
			return true
		}
	}
	return false
}

func (r *eventRecorder) count(state string) int {
	n := 0
	for _, e := range r.all() {
		if e.state == state {
			n++
		}
	}
	return n
}

func (r *eventRecorder) waitFor(t *testing.T, what string, d time.Duration, cond func([]stateEvent) bool) []stateEvent {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		ev := r.all()
		if cond(ev) {
			return ev
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; events: %+v", what, ev)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type sinkRecorder struct {
	mu   sync.Mutex
	pkts [][]byte
	ch   chan []byte
}

func newSinkRecorder() *sinkRecorder { return &sinkRecorder{ch: make(chan []byte, 64)} }

func (s *sinkRecorder) OnTunPacket(pkt []byte) {
	cp := append([]byte(nil), pkt...)
	s.mu.Lock()
	s.pkts = append(s.pkts, cp)
	s.mu.Unlock()
	select {
	case s.ch <- cp:
	default:
	}
}

func (s *sinkRecorder) waitPacket(t *testing.T, d time.Duration) []byte {
	t.Helper()
	select {
	case p := <-s.ch:
		return p
	case <-time.After(d):
		t.Fatalf("no tun packet delivered in %s", d)
		return nil
	}
}

// waitPacketMatching returns the first packet delivered within d that match
// accepts, discarding unrelated packets: an in-tunnel liveness probe echo can
// land in the sink while a test is setting up its own packet.
func (s *sinkRecorder) waitPacketMatching(t *testing.T, d time.Duration, match func([]byte) bool) []byte {
	t.Helper()
	deadline := time.After(d)
	for {
		select {
		case p := <-s.ch:
			if match(p) {
				return p
			}
		case <-deadline:
			t.Fatalf("no matching tun packet delivered in %s", d)
			return nil
		}
	}
}

type fdRecorder struct {
	mu  sync.Mutex
	fds []int
}

func (p *fdRecorder) Protect(fd int) bool {
	p.mu.Lock()
	p.fds = append(p.fds, fd)
	p.mu.Unlock()
	return true
}

func (p *fdRecorder) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.fds)
}

// testConfig is the Config the Android app builds, with loopback allowed and
// short timeouts for the host tests.
func testConfig(p Protector, ev Events, sink TunSink) *Config {
	return &Config{
		Protector:       p,
		Events:          ev,
		TunSink:         sink,
		LocalIP:         "127.0.0.1",
		InterfaceName:   "lo",
		InterfaceIndex:  1,
		InterfaceMTU:    1500,
		includeLoopback: true,
		timeouts:        &Timeouts{Keepalive: 2000, Disconnected: 3000, Failed: 4000},
		probeTimeout:    3000,
		authTimeoutMs:   5000,
	}
}

// ipv4Packet builds a minimal IPv4 packet (proto 17, payload "payload").
func ipv4Packet(src, dst [4]byte, id uint16, payload []byte) []byte {
	pkt := make([]byte, 20+len(payload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	binary.BigEndian.PutUint16(pkt[4:6], id)
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipChecksum(pkt[:20]))
	copy(pkt[20:], payload)
	return pkt
}

// ---------------------------------------------------------------------------
// tests

func TestImportProfileV2(t *testing.T) {
	l := startListener(t, "alice", testToken)
	uri := profileURI(t, l, "alice", testToken, "correct horse")
	out, err := ImportProfile(uri, "correct horse")
	if err != nil {
		t.Fatalf("ImportProfile: %v", err)
	}
	var sum struct {
		ProfileID         string                  `json:"profile_id"`
		ProfileName       string                  `json:"profile_name"`
		MTU               int                     `json:"mtu"`
		FingerprintSHA256 string                  `json:"fingerprint_sha256"`
		VPNIPv4CIDR       string                  `json:"vpn_ipv4_cidr"`
		Endpoints         []config.WebRTCEndpoint `json:"endpoints"`
		ProfileJSON       string                  `json:"profile_json"`
	}
	if err := json.Unmarshal([]byte(out), &sum); err != nil {
		t.Fatalf("summary: %v", err)
	}
	if sum.ProfileID != "v2-android-profile" || sum.ProfileName != "Android lab" || sum.MTU != 1100 {
		t.Fatalf("summary = %+v", sum)
	}
	if sum.VPNIPv4CIDR != "10.88.0.0/24" || len(sum.Endpoints) != 1 || sum.Endpoints[0].Transport != config.V2TransportDirect {
		t.Fatalf("endpoints/cidr = %+v / %q", sum.Endpoints, sum.VPNIPv4CIDR)
	}
	if len(sum.FingerprintSHA256) != 64 {
		t.Fatalf("fingerprint = %q", sum.FingerprintSHA256)
	}
	var p config.CanonicalProfile
	if err := json.Unmarshal([]byte(sum.ProfileJSON), &p); err != nil {
		t.Fatalf("profile_json: %v", err)
	}
	if !p.IsV2() || p.WebRTC == nil || p.ClientCredentials.ClientID != "alice" || p.MTU != 1100 {
		t.Fatalf("stored profile lost data: %+v", p)
	}
	if err := config.ValidateProfile(&p); err != nil {
		t.Fatalf("stored profile no longer validates: %v", err)
	}

	if _, err := ImportProfile(uri, "wrong password"); err == nil || !strings.Contains(err.Error(), "decrypt") {
		t.Fatalf("wrong password error = %v", err)
	}
	if _, err := ImportProfile("upn://v1/AAAA", "x"); err == nil || !strings.Contains(err.Error(), "reissue") || !strings.Contains(err.Error(), "upn://v2") {
		t.Fatalf("v1 URI error = %v, want a reissue hint", err)
	}
	if _, err := ImportProfile("not-a-uri", "x"); err == nil {
		t.Fatal("expected error for a non-URI")
	}
	// Tampered ciphertext must fail the AEAD check.
	tampered := []byte(uri)
	tampered[len(tampered)-8] ^= 0x01
	if _, err := ImportProfile(string(tampered), "correct horse"); err == nil {
		t.Fatal("tampered URI must not import")
	}
}

func TestConnectProbeTunStatsAndClose(t *testing.T) {
	l := startListener(t, "alice", testToken)
	pj := profileJSON(t, profileURI(t, l, "alice", testToken, "pw"), "pw")
	prot := &fdRecorder{}
	events := &eventRecorder{}
	sink := newSinkRecorder()

	s, err := Connect(pj, testConfig(prot, events, sink))
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer s.Close()

	// Stage order: endpoint_reachable -> session_establishing -> authenticated ->
	// data_plane_operational (only after the in-tunnel probe answered).
	ev := events.all()
	want := []string{StateEndpointReachable, StateSessionEstablishing, StateAuthenticated, StateDataPlaneOperational}
	if len(ev) < len(want) {
		t.Fatalf("events = %+v", ev)
	}
	for i, w := range want {
		if ev[i].state != w || ev[i].stage != w {
			t.Fatalf("event %d = %+v, want state/stage %q (all: %+v)", i, ev[i], w, ev)
		}
	}
	if prot.count() != 1 {
		t.Fatalf("Protect called %d times, want 1 (the outer UDP socket)", prot.count())
	}

	var info transportiface.SessionInfo
	if err := json.Unmarshal([]byte(s.Info()), &info); err != nil {
		t.Fatalf("Info JSON: %v", err)
	}
	if !strings.HasPrefix(info.VPNIP, "10.88.0.") || info.MTU != 1100 || info.DNS != "10.88.0.1" {
		t.Fatalf("info = %+v", info)
	}
	if !strings.Contains(events.all()[3].detail, "vpn_ip="+info.VPNIP) {
		t.Fatalf("operational detail = %q", events.all()[3].detail)
	}

	// TUN -> tunnel -> server -> tunnel -> TUN round trip.
	var src, dst [4]byte
	copy(src[:], net.ParseIP(info.VPNIP).To4())
	dst = [4]byte{10, 88, 0, 1}
	pkt := ipv4Packet(src, dst, 0x1234, []byte("hello-android"))
	if err := s.SendTun(pkt); err != nil {
		t.Fatalf("SendTun: %v", err)
	}
	got := sink.waitPacket(t, 5*time.Second)
	if !bytes.Equal(got, pkt) {
		t.Fatalf("echoed packet differs: got %d bytes, want %d", len(got), len(pkt))
	}

	// IPv6 and oversize packets are dropped before they reach the tunnel.
	v6 := make([]byte, 40)
	v6[0] = 0x60
	if err := s.SendTun(v6); err != nil {
		t.Fatalf("SendTun(v6): %v", err)
	}
	big := ipv4Packet(src, dst, 0x1235, make([]byte, 1100)) // 1120 bytes > MTU 1100
	if err := s.SendTun(big); err != nil {
		t.Fatalf("SendTun(big): %v", err)
	}
	select {
	case p := <-sink.ch:
		t.Fatalf("dropped packet was delivered: %d bytes", len(p))
	case <-time.After(150 * time.Millisecond):
	}

	var st statsPayload
	if err := json.Unmarshal([]byte(s.Stats()), &st); err != nil {
		t.Fatalf("Stats JSON: %v", err)
	}
	if !st.Connected || st.Session == nil {
		t.Fatalf("stats = %+v", st)
	}
	if st.Session.Transport != transportiface.TransportWebRTC || st.Session.VPNIP != info.VPNIP {
		t.Fatalf("session stats = %+v", st.Session)
	}
	if st.Session.ProbesOK < 1 || st.Session.TunTxFrames < 1 || st.Session.TunRxFrames < 1 {
		t.Fatalf("counters not incremented: %+v", st.Session)
	}
	if st.TxDropped != 2 {
		t.Fatalf("ipv4_tx_dropped = %d, want 2 (IPv6 + oversize)", st.TxDropped)
	}
	if st.MTU != 1100 || st.LastProbeRTTMs <= 0 {
		t.Fatalf("stats mtu/rtt = %+v", st)
	}

	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !events.saw(StateDisconnected, transportiface.StageDisconnected) {
		t.Fatalf("no disconnected event: %+v", events.all())
	}
	if err := s.SendTun(pkt); err == nil {
		t.Fatal("SendTun after Close must fail")
	}
	// Close is idempotent.
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestMTUClampedToPlanRange(t *testing.T) {
	l := startListener(t, "alice", testToken)
	pj := profileJSON(t, profileURI(t, l, "alice", testToken, "pw"), "pw")
	cfg := testConfig(nil, nil, nil)
	cfg.MTU = 1600
	s, err := Connect(pj, cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer s.Close()
	var st statsPayload
	if err := json.Unmarshal([]byte(s.Stats()), &st); err != nil {
		t.Fatal(err)
	}
	if st.MTU != config.V2MaxMTU {
		t.Fatalf("mtu = %d, want clamped %d", st.MTU, config.V2MaxMTU)
	}
	if got := clampMTU(900); got != config.V2MinMTU {
		t.Fatalf("clampMTU(900) = %d", got)
	}
	if got := clampMTU(1380); got != 1380 {
		t.Fatalf("clampMTU(1380) = %d, want 1380 inside the 1100..1500 range", got)
	}
	if got := clampMTU(0); got != config.V2DefaultMTU {
		t.Fatalf("clampMTU(0) = %d, want default %d", got, config.V2DefaultMTU)
	}
}

func TestOpenStreamAndResolve(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "hello through s-N")
	}))
	defer srv.Close()
	target := strings.TrimPrefix(srv.URL, "http://")

	l := startListener(t, "alice", testToken)
	pj := profileJSON(t, profileURI(t, l, "alice", testToken, "pw"), "pw")
	s, err := Connect(pj, testConfig(nil, &eventRecorder{}, nil))
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer s.Close()

	st, err := s.OpenStream(target)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	req := fmt.Sprintf("GET / HTTP/1.0\r\nHost: %s\r\n\r\n", target)
	if _, err := st.Write([]byte(req)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	body, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !strings.Contains(string(body), "hello through s-N") {
		t.Fatalf("body = %q", body)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("stream Close: %v", err)
	}

	ips, err := s.resolve("example.test", 1)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(ips) != 1 || ips[0] != "192.0.2.1" {
		t.Fatalf("Resolve = %v", ips)
	}
	if js, err := s.Resolve("example.test", 1); err != nil || js != `["192.0.2.1"]` {
		t.Fatalf("Resolve JSON = %q, %v", js, err)
	}

	var stats statsPayload
	_ = json.Unmarshal([]byte(s.Stats()), &stats)
	if stats.Session == nil || stats.Session.StreamsOpened != 1 || stats.Session.DNSQueries != 2 || stats.Session.StreamBytesDown == 0 {
		t.Fatalf("stats = %+v", stats.Session)
	}
}

func TestRedialResumesSameIP(t *testing.T) {
	l := startListener(t, "alice", testToken)
	pj := profileJSON(t, profileURI(t, l, "alice", testToken, "pw"), "pw")
	events := &eventRecorder{}
	sink := newSinkRecorder()
	s, err := Connect(pj, testConfig(&fdRecorder{}, events, sink))
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer s.Close()

	var first transportiface.SessionInfo
	if err := json.Unmarshal([]byte(s.Info()), &first); err != nil {
		t.Fatal(err)
	}
	if err := s.Redial("127.0.0.1", "lo", 1, 1500); err != nil {
		t.Fatalf("Redial: %v", err)
	}
	events.waitFor(t, "second data_plane_operational", 25*time.Second, func(ev []stateEvent) bool {
		n := 0
		for _, e := range ev {
			if e.state == StateDataPlaneOperational {
				n++
			}
		}
		return n >= 2
	})
	if !events.saw(StateReconnecting, transportiface.StageReconnecting) {
		t.Fatalf("no reconnecting event: %+v", events.all())
	}
	var second transportiface.SessionInfo
	if err := json.Unmarshal([]byte(s.Info()), &second); err != nil {
		t.Fatal(err)
	}
	if second.VPNIP != first.VPNIP {
		t.Fatalf("vpn ip changed across redial: %s -> %s", first.VPNIP, second.VPNIP)
	}
	if second.SessionID == first.SessionID {
		t.Fatal("redial did not create a new session")
	}
	var st statsPayload
	_ = json.Unmarshal([]byte(s.Stats()), &st)
	if st.Reconnects != 1 {
		t.Fatalf("reconnects = %d, want 1", st.Reconnects)
	}
	last := events.all()
	lastOp := last[len(last)-1]
	if lastOp.state != StateDataPlaneOperational || !strings.Contains(lastOp.detail, "resumed=true") {
		t.Fatalf("last event = %+v", lastOp)
	}

	// The new session carries packets.
	var src, dst [4]byte
	copy(src[:], net.ParseIP(second.VPNIP).To4())
	dst = [4]byte{10, 88, 0, 1}
	pkt := ipv4Packet(src, dst, 0x2222, []byte("after-redial"))
	if err := s.SendTun(pkt); err != nil {
		t.Fatalf("SendTun after redial: %v", err)
	}
	if got := sink.waitPacketMatching(t, 5*time.Second, func(p []byte) bool { return bytes.Equal(p, pkt) }); !bytes.Equal(got, pkt) {
		t.Fatalf("echo after redial differs")
	}
}

func TestReconnectAfterServerSessionKilled(t *testing.T) {
	l := startListener(t, "alice", testToken)
	pj := profileJSON(t, profileURI(t, l, "alice", testToken, "pw"), "pw")
	events := &eventRecorder{}
	s, err := Connect(pj, testConfig(&fdRecorder{}, events, nil))
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer s.Close()
	var first transportiface.SessionInfo
	_ = json.Unmarshal([]byte(s.Info()), &first)

	sessions := l.Sessions()
	if len(sessions) != 1 {
		t.Fatalf("server sessions = %d, want 1", len(sessions))
	}
	if err := sessions[0].Close(); err != nil {
		t.Fatalf("close server session: %v", err)
	}
	// Review L11: as soon as the session dies the client must stop reporting
	// it as connected and refuse packets with errNoSession until the
	// reconnect completes.
	probePkt := ipv4Packet([4]byte{10, 88, 0, 1}, [4]byte{1, 1, 1, 1}, 0x4242, []byte("l11"))
	sawDisconnected := false
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var cur statsPayload
		_ = json.Unmarshal([]byte(s.Stats()), &cur)
		if cur.Connected {
			time.Sleep(time.Millisecond)
			continue
		}
		sawDisconnected = true
		if err := s.SendTun(probePkt); !errors.Is(err, errNoSession) {
			t.Fatalf("SendTun during reconnect = %v, want errNoSession", err)
		}
		break
	}
	if !sawDisconnected {
		t.Fatal("Stats kept reporting connected=true after the server session was closed (L11)")
	}
	events.waitFor(t, "reconnect to data_plane_operational", 25*time.Second, func(ev []stateEvent) bool {
		n := 0
		for _, e := range ev {
			if e.state == StateDataPlaneOperational {
				n++
			}
		}
		return n >= 2 && ev[len(ev)-1].state == StateDataPlaneOperational
	})
	var second transportiface.SessionInfo
	_ = json.Unmarshal([]byte(s.Info()), &second)
	if second.VPNIP != first.VPNIP {
		t.Fatalf("vpn ip changed after reconnect: %s -> %s", first.VPNIP, second.VPNIP)
	}
	if second.SessionID == first.SessionID {
		t.Fatal("session was not replaced")
	}
	var st statsPayload
	_ = json.Unmarshal([]byte(s.Stats()), &st)
	if st.Reconnects != 1 || !st.Connected {
		t.Fatalf("stats = %+v", st)
	}
}

// TestConnectUnknownCredentialsFail: a profile whose credentials the server
// does not know (wrong token, revoked client, offline server) is dropped
// silently by the listener — it never creates a session for an unknown ufrag.
// The client sees no ctrl channel within AuthTimeout, walks the credential
// slots (a dead session from a crashed process can also hold a ufrag) and
// finally fails with connect_failed.
func TestConnectUnknownCredentialsFail(t *testing.T) {
	l := startListener(t, "alice", testToken)
	pj := profileJSON(t, profileURI(t, l, "alice", "ffffffffffffffffffffffffffffffffffffffffffffffff", "pw"), "pw")
	events := &eventRecorder{}
	cfg := testConfig(&fdRecorder{}, events, nil)
	cfg.authTimeoutMs = 400
	start := time.Now()
	_, err := Connect(pj, cfg)
	if err == nil {
		t.Fatal("Connect must fail when the server does not know the credentials")
	}
	if !strings.Contains(err.Error(), "ctrl channel did not open") {
		t.Fatalf("error = %v", err)
	}
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Fatalf("Connect took %s with a 400 ms auth timeout", elapsed)
	}
	ev := events.all()
	if len(ev) == 0 || ev[len(ev)-1].state != StateError || ev[len(ev)-1].stage != StageConnectFailed {
		t.Fatalf("events = %+v", ev)
	}
	if n := l.UnknownUfrags(); n == 0 {
		t.Fatal("listener should have counted the unknown ufrag")
	}
}

// TestCancelConnectAbortsDial proves review M17: CancelConnect (Android
// WebrtcBridge.cancelConnect) makes a Connect that is waiting for the server
// return promptly with a cancelled error instead of blocking until the AUTH /
// ICE timeout, and the session emits an error state.
func TestCancelConnectAbortsDial(t *testing.T) {
	l := startListener(t, "alice", testToken)

	// A UDP socket that never answers, so the dial stays waiting on the server.
	dead, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()

	// A properly signed profile whose endpoint is the silent socket.
	ep := l.Endpoint()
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
		ServerEndpoints: []config.WebRTCEndpoint{{
			Transport:       config.V2TransportDirect,
			Address:         "127.0.0.1",
			Port:            dead.LocalAddr().(*net.UDPAddr).Port,
			DTLSFingerprint: ep.Fingerprint,
		}},
		ClientCredentials: config.V2ClientCredentials{ClientID: "alice", AuthToken: testToken},
		MTU:               1100,
		RoutingPolicy:     config.RoutingPolicy{FullTunnel: true},
		DNSDefaults:       config.DNSDefaults{Mode: "auto"},
		VPNAddresses:      config.VPNAddresses{IPv4CIDR: "10.88.0.0/24"},
	}
	if err := config.SignV2Profile(&payload, priv); err != nil {
		t.Fatalf("sign v2 profile: %v", err)
	}
	uri, err := config.EncryptProfileV2(payload, "pw")
	if err != nil {
		t.Fatalf("encrypt v2 profile: %v", err)
	}
	pj := profileJSON(t, uri, "pw")

	events := &eventRecorder{}
	cfg := testConfig(&fdRecorder{}, events, nil)
	cfg.authTimeoutMs = 30000 // only CancelConnect can end the dial this fast

	type result struct {
		s   *Session
		err error
	}
	done := make(chan result, 1)
	go func() {
		s, err := Connect(pj, cfg)
		done <- result{s, err}
	}()

	time.Sleep(500 * time.Millisecond)
	start := time.Now()
	CancelConnect()
	var res result
	select {
	case res = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Connect did not return after CancelConnect")
	}
	if res.s != nil || res.err == nil || !strings.Contains(res.err.Error(), "cancelled") {
		t.Fatalf("Connect after CancelConnect = (%v, %v), want a cancelled error", res.s, res.err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("CancelConnect took %s to abort the dial", elapsed)
	}
	ev := events.all()
	if len(ev) == 0 || ev[len(ev)-1].state != StateError {
		t.Fatalf("events = %+v, want a trailing error state", ev)
	}
	// With nothing connecting it is a no-op.
	CancelConnect()
}

func TestConnectRejectsNonV2Profile(t *testing.T) {
	v1 := config.CanonicalProfile{
		AllowedTransports: []string{"tcp"},
		ClientCredentials: config.ClientCredentials{ClientID: "a", AuthToken: "b"},
		MTU:               1380,
		ProfileID:         "v1",
		ProfileName:       "legacy",
		ProtocolVersion:   1,
		ServerEndpoints:   []string{"127.0.0.1:9443"},
	}
	b, _ := json.Marshal(v1)
	if _, err := Connect(string(b), &Config{}); err == nil || !strings.Contains(err.Error(), "reissue") {
		t.Fatalf("Connect(v1) error = %v, want a reissue hint", err)
	}
	if _, err := Connect("{not json", &Config{}); err == nil {
		t.Fatal("Connect must refuse malformed JSON")
	}
}

func TestProtectFailureAbortsConnect(t *testing.T) {
	l := startListener(t, "alice", testToken)
	pj := profileJSON(t, profileURI(t, l, "alice", testToken, "pw"), "pw")
	cfg := testConfig(failingProtector{}, &eventRecorder{}, nil)
	if _, err := Connect(pj, cfg); err == nil || !strings.Contains(err.Error(), "protect") {
		t.Fatalf("Connect with a rejecting Protector: err = %v", err)
	}
}

type failingProtector struct{}

func (failingProtector) Protect(int) bool { return false }
