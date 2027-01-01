package controller

import (
	"bufio"
	"bytes"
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
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/netpolicy"
	"github.com/upn-network/upn/core/go/internal/transportiface"
	"github.com/upn-network/upn/core/go/internal/webrtc"
)

const ctrlV2Token = "0123456789abcdef0123456789abcdef0123456789abcdef"

// pongDataPlane is an in-memory server DataPlane for the controller tests: it
// leases 10.88.0.10.. addresses and, when reply is true, answers an ICMP echo
// request to the gateway (x.y.z.1) from the leased address with an echo reply,
// which is what the client's in-tunnel Probe waits for.
type pongDataPlane struct {
	mu       sync.Mutex
	reserved map[[4]byte]bool
	attached map[[4]byte]func([]byte)
	reply    bool
	replies  int
	injects  int
	attaches int
}

func newPongDataPlane(reply bool) *pongDataPlane {
	return &pongDataPlane{reserved: make(map[[4]byte]bool), attached: make(map[[4]byte]func([]byte)), reply: reply}
}

func (d *pongDataPlane) Reserve() ([4]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i := byte(10); i < 250; i++ {
		ip := [4]byte{10, 88, 0, i}
		if !d.reserved[ip] {
			d.reserved[ip] = true
			return ip, nil
		}
	}
	return [4]byte{}, fmt.Errorf("pool exhausted")
}

func (d *pongDataPlane) Release(ip [4]byte) {
	d.mu.Lock()
	delete(d.reserved, ip)
	d.mu.Unlock()
}

func (d *pongDataPlane) AttachClientKeepLease(ip [4]byte, deliver func([]byte)) func() {
	d.mu.Lock()
	d.attached[ip] = deliver
	d.attaches++
	d.mu.Unlock()
	return func() {
		d.mu.Lock()
		delete(d.attached, ip)
		d.mu.Unlock()
	}
}

// InjectClientPacket receives a packet the client sent on the tun channel. If
// it is an ICMP echo request to the gateway it answers with an echo reply.
func (d *pongDataPlane) InjectClientPacket(ip [4]byte, pkt []byte) {
	d.mu.Lock()
	d.injects++
	reply := d.reply
	deliver := d.attached[ip]
	d.mu.Unlock()
	if !reply || deliver == nil || len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 1 || pkt[20] != 8 {
		return
	}
	ihl := int(pkt[0]&0x0f) * 4
	if len(pkt) < ihl+8 {
		return
	}
	gw := [4]byte{ip[0], ip[1], ip[2], 1}
	if !bytes.Equal(pkt[16:20], gw[:]) {
		return
	}
	icmp := append([]byte(nil), pkt[ihl:]...)
	icmp[0] = 0 // echo reply
	icmp[1] = 0
	binary.BigEndian.PutUint16(icmp[2:4], 0)
	binary.BigEndian.PutUint16(icmp[2:4], ipChecksum(icmp))
	out := make([]byte, 20+len(icmp))
	out[0] = 0x45
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	binary.BigEndian.PutUint16(out[4:6], binary.BigEndian.Uint16(pkt[4:6]))
	out[8] = 64
	out[9] = 1
	copy(out[12:16], pkt[16:20]) // src = gateway
	copy(out[16:20], pkt[12:16]) // dst = leased ip
	binary.BigEndian.PutUint16(out[10:12], ipChecksum(out[:20]))
	copy(out[20:], icmp)
	d.mu.Lock()
	d.replies++
	d.mu.Unlock()
	go deliver(out)
}

func (d *pongDataPlane) Info() (int, string) { return 1100, "10.88.0.1" }

func (d *pongDataPlane) stats() (attaches, injects, replies int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.attaches, d.injects, d.replies
}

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

func startWebRTCListener(t *testing.T, dp webrtc.DataPlane) *webrtc.Listener {
	t.Helper()
	policy, err := netpolicy.New(true, nil)
	if err != nil {
		t.Fatalf("netpolicy.New: %v", err)
	}
	reg := webrtc.NewRegistry()
	reg.Set("alice", webrtc.CredentialKey(ctrlV2Token), false)
	l, err := webrtc.Listen(webrtc.ListenerConfig{
		Addr:            "127.0.0.1:0",
		Registry:        reg,
		MTU:             1100,
		IncludeLoopback: true,
		AuthTimeout:     5 * time.Second,
		DataPlane:       dp,
		Streams:         webrtc.NewStreamDialer(policy, 1100-40),
		ResumeGrace:     30 * time.Second,
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// v2ProfileForListener builds a signed upn://v2 profile that points at the
// in-process listener (its UDP port and DTLS fingerprint).
func v2ProfileForListener(t *testing.T, l *webrtc.Listener, token string) config.CanonicalProfile {
	t.Helper()
	ep := l.Endpoint()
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
		ServerEndpoints: []config.WebRTCEndpoint{{
			Transport:       config.V2TransportDirect,
			Address:         ep.Addr,
			Port:            ep.Port,
			DTLSFingerprint: ep.Fingerprint,
		}},
		ClientCredentials: config.V2ClientCredentials{ClientID: "alice", AuthToken: token},
		MTU:               1100,
		RoutingPolicy:     config.RoutingPolicy{FullTunnel: true},
		DNSDefaults:       config.DNSDefaults{Mode: "auto"},
		VPNAddresses:      config.VPNAddresses{IPv4CIDR: "10.88.0.0/24"},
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

func newWebRTCController(t *testing.T, l *webrtc.Listener) (*Controller, config.CanonicalProfile) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	c := NewController()
	if err := c.SetTransport(TransportWebRTC); err != nil {
		t.Fatalf("SetTransport(webrtc): %v", err)
	}
	c.SetWebRTCTransport(&webrtc.Transport{Dial: webrtc.DialConfig{
		IncludeLoopback: true,
		Timeouts:        webrtc.Timeouts{Keepalive: 2 * time.Second, Disconnected: 3 * time.Second, Failed: 4 * time.Second},
	}})
	c.SetProbeTimeout(3 * time.Second)
	p := v2ProfileForListener(t, l, ctrlV2Token)
	if _, err := c.Profiles().Import(p); err != nil {
		t.Fatalf("import v2 profile: %v", err)
	}
	return c, p
}

func waitStateWithin(t *testing.T, c *Controller, want ConnectionState, d time.Duration) StatusSnapshot {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		st := c.Status()
		if st.State == want {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("state = %s (stage=%s last_error=%q), want %s", st.State, st.Stage, st.LastError, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// stateRecorder collects the state_changed events emitted by the controller.
type stateRecorder struct {
	mu     sync.Mutex
	states []ConnectionState
	stages []string
}

func recordStates(c *Controller) *stateRecorder {
	r := &stateRecorder{}
	ch := c.Subscribe()
	go func() {
		for ev := range ch {
			if ev.Type != "state_changed" {
				continue
			}
			if snap, ok := ev.Payload.(StatusSnapshot); ok {
				r.mu.Lock()
				r.states = append(r.states, snap.State)
				r.stages = append(r.stages, snap.Stage)
				r.mu.Unlock()
			}
		}
	}()
	return r
}

func (r *stateRecorder) snapshot() ([]ConnectionState, []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]ConnectionState(nil), r.states...), append([]string(nil), r.stages...)
}

// waitSaw polls the recorder for up to d: events are delivered through a
// buffered channel, so under -race the recorder goroutine can lag behind the
// state change that waitStateWithin already observed.
func (r *stateRecorder) waitSaw(state ConnectionState, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if r.saw(state) {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return r.saw(state)
}

func (r *stateRecorder) saw(state ConnectionState) bool {
	states, _ := r.snapshot()
	for _, s := range states {
		if s == state {
			return true
		}
	}
	return false
}

// bufferedConn reads any bytes already buffered by a bufio.Reader first.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// socks5Connect performs a SOCKS5 CONNECT to target through proxyAddr.
func socks5Connect(t *testing.T, proxyAddr, target string) net.Conn {
	t.Helper()
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatalf("target %q: %v", target, err)
	}
	ip := net.ParseIP(host).To4()
	if ip == nil {
		t.Fatalf("socks5 test helper needs an IPv4 target, got %q", host)
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		t.Fatalf("port %q: %v", portStr, err)
	}
	c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("socks5 greeting: %v", err)
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(c, greet); err != nil || greet[0] != 5 || greet[1] != 0 {
		t.Fatalf("socks5 greeting reply %v err=%v", greet, err)
	}
	req := []byte{0x05, 0x01, 0x00, 0x01}
	req = append(req, ip...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		t.Fatalf("socks5 connect: %v", err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		t.Fatalf("socks5 reply: %v", err)
	}
	if head[0] != 5 || head[1] != 0 {
		t.Fatalf("socks5 connect refused: rep=%d", head[1])
	}
	rest := make([]byte, 6)
	if head[3] == 0x01 {
		rest = rest[:6]
	} else {
		t.Fatalf("socks5 reply atyp %d unsupported in test helper", head[3])
	}
	if _, err := io.ReadFull(c, rest); err != nil {
		t.Fatalf("socks5 reply addr: %v", err)
	}
	_ = c.SetDeadline(time.Time{})
	return c
}

// httpConnect performs an HTTP CONNECT to target through proxyAddr.
func httpConnect(t *testing.T, proxyAddr, target string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		t.Fatalf("CONNECT write: %v", err)
	}
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("CONNECT read: %v", err)
	}
	if !strings.Contains(line, " 200 ") {
		t.Fatalf("CONNECT status: %q", line)
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("CONNECT headers: %v", err)
		}
		if l == "\r\n" || l == "\n" {
			break
		}
	}
	_ = c.SetDeadline(time.Time{})
	return &bufferedConn{Conn: c, r: br}
}

func httpGetVia(t *testing.T, conn net.Conn, host string) string {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host); err != nil {
		t.Fatalf("GET write: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	return string(body)
}

// rawTCPServer starts a TCP listener whose single connection is handled by fn.
func rawTCPServer(t *testing.T, fn func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				fn(c)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

// TestWebRTCExitCriteriaProfileConnectProbeAndStreams is the M3 exit criterion
// "profile -> Connect -> DataPlaneOperational -> SOCKS5 and HTTP CONNECT
// through s-N streams": the state machine passes EndpointReachable ->
// SessionEstablishing -> Authenticated -> DataPlaneOperational, the probe is a
// real ICMP echo over the tun channel answered by the server data plane, and
// both proxy protocols reach a real HTTP server through s-N streams.
func TestWebRTCExitCriteriaProfileConnectProbeAndStreams(t *testing.T) {
	dp := newPongDataPlane(true)
	l := startWebRTCListener(t, dp)
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello through s-N"))
	}))
	defer hs.Close()
	target := strings.TrimPrefix(hs.URL, "http://")

	c, _ := newWebRTCController(t, l)
	rec := recordStates(c)
	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	st := waitStateWithin(t, c, StateDataPlaneOperational, 15*time.Second)
	if st.Stage != transportiface.StageDataPlaneOperational {
		t.Fatalf("stage = %q", st.Stage)
	}
	if !st.SessionVerified || st.ActiveTransport != "webrtc" || st.LocalProxyAddr == "" {
		t.Fatalf("status after connect: %+v", st)
	}
	if st.LastError != "" {
		t.Fatalf("last_error = %q", st.LastError)
	}

	// The state machine must have passed through the intermediate states in
	// order, and DataPlaneOperational must come after the probe answered.
	if !rec.waitSaw(StateDataPlaneOperational, 2*time.Second) {
		states, _ := rec.snapshot()
		t.Fatalf("recorder did not see DataPlaneOperational: %v", states)
	}
	states, _ := rec.snapshot()
	order := []ConnectionState{StateConnecting, StateEndpointReachable, StateSessionEstablishing, StateAuthenticated, StateDataPlaneOperational}
	idx := 0
	for _, s := range states {
		if idx < len(order) && s == order[idx] {
			idx++
		}
	}
	if idx != len(order) {
		t.Fatalf("state order %v missing steps (matched %d of %v)", states, idx, order)
	}
	_, injects, replies := dp.stats()
	if injects == 0 || replies == 0 {
		t.Fatalf("probe did not go through the tun channel: injects=%d replies=%d", injects, replies)
	}

	// SOCKS5 CONNECT through the local proxy -> s-N stream -> HTTP target.
	s5 := socks5Connect(t, st.LocalProxyAddr, target)
	if body := httpGetVia(t, s5, target); body != "hello through s-N" {
		t.Fatalf("socks5 body = %q", body)
	}

	// HTTP CONNECT through the same proxy.
	hc := httpConnect(t, st.LocalProxyAddr, target)
	if body := httpGetVia(t, hc, target); body != "hello through s-N" {
		t.Fatalf("http connect body = %q", body)
	}

	// get_stats: counters from the real session.
	stats := c.Stats()
	if stats.Session == nil {
		t.Fatal("get_stats has no session counters while operational")
	}
	if stats.ActiveTransport != "webrtc" || stats.Endpoint == "" || !stats.HasResumeToken {
		t.Fatalf("stats: %+v", stats)
	}
	if stats.Session.VPNIP == "" || stats.Session.SessionID == "" {
		t.Fatalf("session identity missing: %+v", stats.Session)
	}
	if stats.Session.ProbesOK < 1 || stats.Session.ProbesSent < 1 {
		t.Fatalf("probe counters: sent=%d ok=%d", stats.Session.ProbesSent, stats.Session.ProbesOK)
	}
	if stats.Session.StreamsOpened < 2 || stats.Session.StreamsFailed != 0 {
		t.Fatalf("stream counters: opened=%d failed=%d", stats.Session.StreamsOpened, stats.Session.StreamsFailed)
	}
	if stats.Session.StreamBytesDown == 0 || stats.Session.StreamBytesUp == 0 {
		t.Fatalf("stream bytes: up=%d down=%d", stats.Session.StreamBytesUp, stats.Session.StreamBytesDown)
	}
	if stats.ProxyRxBytes == 0 || stats.ProxyTxBytes == 0 {
		t.Fatalf("proxy bytes: rx=%d tx=%d", stats.ProxyRxBytes, stats.ProxyTxBytes)
	}
	if stats.Reconnects != 0 {
		t.Fatalf("reconnects = %d", stats.Reconnects)
	}

	if err := c.Disconnect(); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	st = c.Status()
	if st.State != StateDisconnected || st.LocalProxyAddr != "" || st.SessionVerified {
		t.Fatalf("after disconnect: %+v", st)
	}
	if stats := c.Stats(); stats.Session != nil {
		t.Fatalf("session counters still reported after disconnect: %+v", stats.Session)
	}
}

// TestWebRTCHalfCloseResponseWithoutContentLength: an HTTP response with no
// Content-Length is terminated by the target's FIN. The proxy must pass that
// half-close through the s-N stream to the client so the response completes.
func TestWebRTCHalfCloseResponseWithoutContentLength(t *testing.T) {
	dp := newPongDataPlane(true)
	l := startWebRTCListener(t, dp)
	const body = "streamed body without content-length"
	target := rawTCPServer(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if line == "\r\n" || line == "\n" {
				break
			}
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + body))
		// No Content-Length: the client only knows the body ended when the
		// connection closes.
	})

	c, _ := newWebRTCController(t, l)
	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	st := waitStateWithin(t, c, StateDataPlaneOperational, 15*time.Second)

	conn := socks5Connect(t, st.LocalProxyAddr, target)
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", target); err != nil {
		t.Fatalf("write request: %v", err)
	}
	// Read to EOF: this only returns if the proxy forwards the upstream FIN.
	raw, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read to EOF: %v (got %d bytes: %q)", err, len(raw), raw)
	}
	if !strings.HasSuffix(string(raw), body) {
		t.Fatalf("response = %q, want suffix %q", raw, body)
	}
	if err := c.Disconnect(); err != nil {
		t.Fatal(err)
	}
}

// TestWebRTCHalfCloseClientRequest: the client half-closes its side of the
// proxy connection (FIN after the request); the target only answers once it
// sees EOF, so the response proves the FIN was carried through the s-N stream
// (CLOSE frame) and the reply still comes back.
func TestWebRTCHalfCloseClientRequest(t *testing.T) {
	dp := newPongDataPlane(true)
	l := startWebRTCListener(t, dp)
	const body = "answered after client half-close"
	target := rawTCPServer(t, func(c net.Conn) {
		req, err := io.ReadAll(c) // returns only on client FIN
		if err != nil || !strings.HasPrefix(string(req), "GET ") {
			return
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: " + fmt.Sprint(len(body)) + "\r\n\r\n" + body))
	})

	c, _ := newWebRTCController(t, l)
	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	st := waitStateWithin(t, c, StateDataPlaneOperational, 15*time.Second)

	conn := socks5Connect(t, st.LocalProxyAddr, target)
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", target); err != nil {
		t.Fatalf("write request: %v", err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite: %v", err)
	}
	resp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if !strings.HasSuffix(string(resp), body) {
		t.Fatalf("response = %q, want body %q", resp, body)
	}
	if err := c.Disconnect(); err != nil {
		t.Fatal(err)
	}
}

// TestWebRTCReconnectAfterServerSessionKilled: killing the server session
// moves the controller to Reconnecting, opens a new session that resumes the
// same leased address through the resume token on a new credential slot, and
// returns to DataPlaneOperational with working streams.
func TestWebRTCReconnectAfterServerSessionKilled(t *testing.T) {
	dp := newPongDataPlane(true)
	l := startWebRTCListener(t, dp)
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("still here"))
	}))
	defer hs.Close()
	target := strings.TrimPrefix(hs.URL, "http://")

	c, _ := newWebRTCController(t, l)
	rec := recordStates(c)
	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitStateWithin(t, c, StateDataPlaneOperational, 15*time.Second)
	first := c.Stats()
	if first.Session == nil {
		t.Fatal("no session stats after first connect")
	}
	firstID, firstIP := first.Session.SessionID, first.Session.VPNIP

	// Kill the server side of the session.
	sessions := l.Sessions()
	if len(sessions) != 1 {
		t.Fatalf("server sessions = %d, want 1", len(sessions))
	}
	serverSess := sessions[0]
	serverLease, ok := serverSess.Lease()
	if !ok {
		t.Fatal("server session has no lease")
	}
	if err := serverSess.Close(); err != nil {
		t.Fatalf("close server session: %v", err)
	}

	// The controller must notice and reconnect on its own.
	deadline := time.Now().Add(25 * time.Second)
	for {
		stats := c.Stats()
		if stats.State == StateDataPlaneOperational && stats.Reconnects >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no reconnect: state=%s stage=%s reconnects=%d last_error=%q", stats.State, stats.Stage, stats.Reconnects, c.Status().LastError)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !rec.waitSaw(StateReconnecting, 2*time.Second) {
		states, _ := rec.snapshot()
		t.Fatalf("never saw Reconnecting: %v", states)
	}
	second := c.Stats()
	if second.Session == nil {
		t.Fatal("no session stats after reconnect")
	}
	if second.Reconnects != 1 {
		t.Fatalf("reconnects = %d, want 1", second.Reconnects)
	}
	if second.Session.VPNIP != firstIP {
		t.Fatalf("vpn ip changed on reconnect: %s -> %s", firstIP, second.Session.VPNIP)
	}
	if second.Session.SessionID == firstID {
		t.Fatal("session id did not change on reconnect")
	}
	if !second.HasResumeToken {
		t.Fatal("resume token missing after reconnect")
	}
	// Same lease on the server side, now held by a new session.
	newSessions := l.Sessions()
	if len(newSessions) != 1 {
		t.Fatalf("server sessions after reconnect = %d, want 1", len(newSessions))
	}
	if lease, ok := newSessions[0].Lease(); !ok || lease != serverLease {
		t.Fatalf("server lease = %v ok=%v, want %v", lease, ok, serverLease)
	}
	if newSessions[0].ID() == serverSess.ID() {
		t.Fatal("server session was not replaced")
	}
	// The probe ran again on the new session.
	if second.Session.ProbesOK < 1 {
		t.Fatalf("new session probes ok = %d", second.Session.ProbesOK)
	}

	// Streams work through the new session.
	conn := socks5Connect(t, c.Status().LocalProxyAddr, target)
	if body := httpGetVia(t, conn, target); body != "still here" {
		t.Fatalf("body after reconnect = %q", body)
	}
	if st := c.Stats(); st.Session == nil || st.Session.StreamsOpened < 1 {
		t.Fatalf("stream counter not updated on the new session: %+v", st.Session)
	}
	if err := c.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if st := c.Status(); st.State != StateDisconnected {
		t.Fatalf("state after disconnect = %s", st.State)
	}
}

// TestWebRTCProbeFailureNeverOperational: a server whose data plane never
// answers the in-tunnel probe must never reach DataPlaneOperational; the
// attempt ends in Error with stage probe_failed and no proxy is exposed.
func TestWebRTCProbeFailureNeverOperational(t *testing.T) {
	dp := newPongDataPlane(false) // attached, but never replies
	l := startWebRTCListener(t, dp)
	c, _ := newWebRTCController(t, l)
	c.SetProbeTimeout(1200 * time.Millisecond)
	rec := recordStates(c)

	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	st := waitStateWithin(t, c, StateError, 20*time.Second)
	if st.Stage != transportiface.StageProbeFailed {
		t.Fatalf("stage = %q, want probe_failed", st.Stage)
	}
	if !strings.Contains(st.LastError, "probe") {
		t.Fatalf("last_error = %q", st.LastError)
	}
	if st.LocalProxyAddr != "" {
		t.Fatalf("proxy exposed without a working data plane: %s", st.LocalProxyAddr)
	}
	if rec.saw(StateDataPlaneOperational) || rec.saw(StateConnected) {
		states, _ := rec.snapshot()
		t.Fatalf("operational state reached without a probe answer: %v", states)
	}
	if !rec.waitSaw(StateAuthenticated, 2*time.Second) {
		// The session did authenticate (AUTH_OK), so the failure is the probe,
		// not the handshake.
		states, _ := rec.snapshot()
		t.Fatalf("never authenticated before probe failure: %v", states)
	}
	stats := c.Stats()
	if stats.Session != nil {
		t.Fatalf("stats report a session after failed probe: %+v", stats.Session)
	}
	if stats.Reconnects != 0 || stats.State != StateError {
		t.Fatalf("stats: %+v", stats)
	}
	_, injects, replies := dp.stats()
	if injects == 0 {
		t.Fatal("probe never reached the server data plane")
	}
	if replies != 0 {
		t.Fatalf("unexpected replies: %d", replies)
	}
	// The server session is torn down by the client after the failed probe.
	deadline := time.Now().Add(5 * time.Second)
	for len(l.Sessions()) != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := len(l.Sessions()); n != 0 {
		t.Fatalf("server sessions still open after failed probe: %d", n)
	}
}

// TestWebRTCTransportRejectsV1Profile: the v1 profile path was removed in
// M8. Importing a v1 profile is refused with the reissue message, and a v1
// profile already sitting in profiles.json (written by an older build) fails
// Connect with the same message, stage endpoint_unreachable and no server
// contact.
func TestWebRTCTransportRejectsV1Profile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	v1 := config.CanonicalProfile{
		AllowedTransports: []string{"wss", "tcp_tls"},
		ClientCredentials: config.ClientCredentials{ClientID: "old-client", AuthToken: strings.Repeat("ab", 24)},
		MTU:               1380,
		ProfileID:         "v1-profile",
		ProfileName:       "Old Gateway",
		ProtocolVersion:   1,
		ServerEndpoints:   []string{"203.0.113.9:8443"},
		VPNAddresses:      config.VPNAddresses{IPv4CIDR: "10.88.0.2/24"},
	}
	storeFile := filepath.Join(dir, "upn", "profiles.json")
	if err := os.MkdirAll(filepath.Dir(storeFile), 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"active_id": v1.ProfileID,
		"entries":   []map[string]any{{"profile": v1, "last_connected_at": 0}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(storeFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	c := NewController()
	if err := c.SetTransport(TransportWebRTC); err != nil {
		t.Fatal(err)
	}
	// Re-importing the v1 profile through the API is refused.
	if _, err := c.Profiles().Import(v1); !errors.Is(err, config.ErrLegacyProfile) {
		t.Fatalf("Import(v1) error = %v, want ErrLegacyProfile", err)
	}
	// The stored v1 profile loads (old profiles.json) but cannot connect.
	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	st := waitStateWithin(t, c, StateError, 5*time.Second)
	for _, want := range []string{"upn://v1", "no longer supported", "reissue", "upn://v2"} {
		if !strings.Contains(st.LastError, want) {
			t.Fatalf("last_error = %q, want a reissue hint containing %q", st.LastError, want)
		}
	}
	// Review M5: a refused profile is reported as profile_invalid.
	if st.Stage != StageProfileInvalid {
		t.Fatalf("stage = %q, want %q", st.Stage, StageProfileInvalid)
	}
	if st.LocalProxyAddr != "" {
		t.Fatalf("proxy exposed for a v1 profile: %s", st.LocalProxyAddr)
	}
	if c.Transport() != TransportWebRTC {
		t.Fatalf("Transport() = %q", c.Transport())
	}
}

// TestWebRTCConnectCancelDuringProbe: Disconnect while the probe is still
// waiting stops the attempt and leaves the controller Disconnected.
func TestWebRTCConnectCancelDuringProbe(t *testing.T) {
	dp := newPongDataPlane(false)
	l := startWebRTCListener(t, dp)
	c, _ := newWebRTCController(t, l)
	c.SetProbeTimeout(30 * time.Second)
	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitStateWithin(t, c, StateAuthenticated, 15*time.Second)
	// Give the probe a moment to start.
	time.Sleep(150 * time.Millisecond)
	if err := c.Disconnect(); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	if st := c.Status(); st.State != StateDisconnected || st.LocalProxyAddr != "" {
		t.Fatalf("after cancel: %+v", st)
	}
	if stats := c.Stats(); stats.Session != nil || stats.State != StateDisconnected {
		t.Fatalf("stats after cancel: %+v", stats)
	}
}

// TestWebRTCSetTransportAndStatsShape: WebRTC is the only transport since
// M8. "webrtc" is accepted, the removed names are refused with a message that
// says so, and Transport() always reports "webrtc".
func TestWebRTCSetTransportAndStatsShape(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	c := NewController()
	if got := c.Transport(); got != TransportWebRTC {
		t.Fatalf("default Transport() = %q, want webrtc", got)
	}
	if err := c.SetTransport("webrtc"); err != nil {
		t.Fatalf("SetTransport(webrtc): %v", err)
	}
	if got := c.Transport(); got != TransportWebRTC {
		t.Fatalf("Transport() = %q", got)
	}
	for _, removed := range []string{"tcp", "wss", "bogus"} {
		err := c.SetTransport(removed)
		if err == nil {
			t.Fatalf("SetTransport(%q) succeeded, want error", removed)
		}
		if !strings.Contains(err.Error(), "WebRTC only") {
			t.Fatalf("SetTransport(%q) error = %v, want a WebRTC-only explanation", removed, err)
		}
	}
	if got := c.Transport(); got != TransportWebRTC {
		t.Fatalf("Transport() after rejected changes = %q", got)
	}
	// get_stats shape: the removed DPI vector field is gone and fallback_reason
	// is present (empty unless TUN fell back to System Proxy).
	raw, err := json.Marshal(c.Stats())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "dpi_vector") || strings.Contains(string(raw), "transport_tcp") {
		t.Fatalf("stats still expose removed fields: %s", raw)
	}
	if !strings.Contains(string(raw), `"transport":"webrtc"`) {
		t.Fatalf("stats missing transport=webrtc: %s", raw)
	}
}

// M5: a profile that was valid when imported but has expired since is refused
// at Connect with the profile_invalid stage, before any socket is opened.
func TestConnectRejectsExpiredProfile(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	l := startWebRTCListener(t, nil)
	ep := l.Endpoint()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	payload := config.V2ProfilePayload{
		ProtocolVersion: config.ProtocolVersionV2,
		ProfileID:       "v2-expiring",
		ProfileName:     "WebRTC expiring",
		IssuedAt:        now.Add(-time.Hour).Unix(),
		ExpiresAt:       now.Add(3 * time.Second).Unix(),
		ServerEndpoints: []config.WebRTCEndpoint{{
			Transport:       config.V2TransportDirect,
			Address:         ep.Addr,
			Port:            ep.Port,
			DTLSFingerprint: ep.Fingerprint,
		}},
		ClientCredentials: config.V2ClientCredentials{ClientID: "alice", AuthToken: ctrlV2Token},
		MTU:               1100,
		RoutingPolicy:     config.RoutingPolicy{FullTunnel: true},
		DNSDefaults:       config.DNSDefaults{Mode: "auto"},
		VPNAddresses:      config.VPNAddresses{IPv4CIDR: "10.88.0.0/24"},
	}
	if err := config.SignV2Profile(&payload, priv); err != nil {
		t.Fatalf("sign v2 profile: %v", err)
	}
	p, err := config.ProfileFromV2(payload)
	if err != nil {
		t.Fatalf("ProfileFromV2: %v", err)
	}
	c := NewController()
	if _, err := c.Profiles().Import(*p); err != nil {
		t.Fatalf("Import: %v", err)
	}
	time.Sleep(3500 * time.Millisecond)
	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	st := waitStateWithin(t, c, StateError, 5*time.Second)
	if st.Stage != StageProfileInvalid {
		t.Fatalf("stage = %q, want %q (last_error=%q)", st.Stage, StageProfileInvalid, st.LastError)
	}
	if !strings.Contains(st.LastError, "expired") {
		t.Fatalf("last_error = %q, want it to mention expiry", st.LastError)
	}
	if st.LocalProxyAddr != "" {
		t.Fatalf("proxy exposed for an expired profile: %s", st.LocalProxyAddr)
	}
}
