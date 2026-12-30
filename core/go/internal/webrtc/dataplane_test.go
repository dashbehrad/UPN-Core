package webrtc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/upn-network/upn/core/go/internal/netpolicy"
)

// ---------------------------------------------------------------------------
// fakes

type fakeInjected struct {
	ip  [4]byte
	pkt []byte
}

// fakeDataPlane is an in-memory DataPlane: it hands out 10.88.0.10.. leases,
// records what the session injects and lets the test push packets to a lease's
// deliver callback.
type fakeDataPlane struct {
	mu       sync.Mutex
	reserved map[[4]byte]bool
	attached map[[4]byte]func([]byte)
	attachID map[[4]byte]int
	nextID   int

	reserveCalls int
	releaseCalls int
	attachCalls  int
	injectCalls  int
	injects      []fakeInjected
}

func newFakeDataPlane() *fakeDataPlane {
	return &fakeDataPlane{
		reserved: make(map[[4]byte]bool),
		attached: make(map[[4]byte]func([]byte)),
		attachID: make(map[[4]byte]int),
	}
}

func (d *fakeDataPlane) Reserve() ([4]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i := byte(10); i < 250; i++ {
		ip := [4]byte{10, 88, 0, i}
		if !d.reserved[ip] {
			d.reserved[ip] = true
			d.reserveCalls++
			return ip, nil
		}
	}
	return [4]byte{}, errors.New("pool exhausted")
}

func (d *fakeDataPlane) Release(ip [4]byte) {
	d.mu.Lock()
	d.releaseCalls++
	delete(d.reserved, ip)
	d.mu.Unlock()
}

func (d *fakeDataPlane) AttachClientKeepLease(ip [4]byte, deliver func([]byte)) func() {
	d.mu.Lock()
	d.nextID++
	id := d.nextID
	d.attached[ip] = deliver
	d.attachID[ip] = id
	d.attachCalls++
	d.mu.Unlock()
	return func() {
		d.mu.Lock()
		if d.attachID[ip] == id {
			delete(d.attached, ip)
			delete(d.attachID, ip)
		}
		d.mu.Unlock()
	}
}

func (d *fakeDataPlane) InjectClientPacket(ip [4]byte, pkt []byte) {
	d.mu.Lock()
	d.injectCalls++
	d.injects = append(d.injects, fakeInjected{ip: ip, pkt: append([]byte(nil), pkt...)})
	d.mu.Unlock()
}

func (d *fakeDataPlane) Info() (int, string) { return 1100, "10.88.0.1" }

func (d *fakeDataPlane) isReserved(ip [4]byte) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.reserved[ip]
}

func (d *fakeDataPlane) reservedCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.reserved)
}

func (d *fakeDataPlane) isAttached(ip [4]byte) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.attached[ip]
	return ok
}

func (d *fakeDataPlane) counts() (reserve, release, attach, inject int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.reserveCalls, d.releaseCalls, d.attachCalls, d.injectCalls
}

func (d *fakeDataPlane) injected() []fakeInjected {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]fakeInjected(nil), d.injects...)
}

func (d *fakeDataPlane) deliver(ip [4]byte, pkt []byte) bool {
	d.mu.Lock()
	fn := d.attached[ip]
	d.mu.Unlock()
	if fn == nil {
		return false
	}
	fn(pkt)
	return true
}

type fakeOpener struct{ calls atomic.Int32 }

func (f *fakeOpener) OpenStream(ctx context.Context, target string) (net.Conn, error) {
	f.calls.Add(1)
	return nil, ErrDialFailed
}

type fakeResolver struct{ calls atomic.Int32 }

func (f *fakeResolver) Resolve(ctx context.Context, name string, qtype uint16) (DNSReply, error) {
	f.calls.Add(1)
	return DNSReply{Answers: []DNSRecord{{Name: name, Type: qtype, TTL: 1, Data: "192.0.2.1"}}}, nil
}

// ---------------------------------------------------------------------------
// helpers

func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func sessionOf(l *Listener) *ServerSession {
	ss := l.Sessions()
	if len(ss) == 0 {
		return nil
	}
	return ss[0]
}

func waitSession(t *testing.T, l *Listener, d time.Duration) *ServerSession {
	t.Helper()
	var s *ServerSession
	waitFor(t, d, "server session", func() bool {
		s = sessionOf(l)
		return s != nil
	})
	return s
}

// ipv4Packet builds a minimal IPv4 packet with a header checksum.
func ipv4Packet(src, dst [4]byte, proto byte, payload []byte) []byte {
	p := make([]byte, 20+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	binary.BigEndian.PutUint16(p[4:6], 1)
	p[8] = 64
	p[9] = proto
	copy(p[12:16], src[:])
	copy(p[16:20], dst[:])
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(p[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(p[10:12], ^uint16(sum))
	copy(p[20:], payload)
	return p
}

// icmpEcho builds an ICMP echo request with a correct checksum.
func icmpEcho(id, seq uint16, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	b[0] = 8
	b[1] = 0
	binary.BigEndian.PutUint16(b[4:6], id)
	binary.BigEndian.PutUint16(b[6:8], seq)
	copy(b[8:], payload)
	var sum uint32
	for i := 0; i < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(b[2:4], ^uint16(sum))
	return b
}

func mustIPv4(t *testing.T, s string) [4]byte {
	t.Helper()
	ip := net.ParseIP(s).To4()
	if ip == nil {
		t.Fatalf("not an IPv4 address: %q", s)
	}
	var b [4]byte
	copy(b[:], ip)
	return b
}

// ---------------------------------------------------------------------------
// tun round trip via AttachClientKeepLease / InjectClientPacket

func TestTunRoundTripDataPlane(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	dp := newFakeDataPlane()
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.DataPlane = dp
		c.ResumeGrace = -1
	})
	sess, err := dialClient(t, l, "alice", testToken, nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer sess.Close()

	lease := [4]byte{10, 88, 0, 10}
	if sess.Auth.VPNIP != FormatIPv4(lease) {
		t.Fatalf("auth_ok vpn_ip = %q, want %q", sess.Auth.VPNIP, FormatIPv4(lease))
	}
	if len(sess.Auth.SessionToken) != 32 {
		t.Fatalf("auth_ok session_token = %q, want 32 hex chars", sess.Auth.SessionToken)
	}
	if sess.Auth.MTU != 1100 || sess.Auth.DNS != "10.88.0.1" {
		t.Fatalf("auth_ok mtu/dns = %d/%q", sess.Auth.MTU, sess.Auth.DNS)
	}
	srv := waitSession(t, l, 5*time.Second)
	if !srv.Authed() {
		t.Fatal("server session not authenticated")
	}
	if got, ok := srv.Lease(); !ok || got != lease {
		t.Fatalf("server lease = %v ok=%v", got, ok)
	}
	waitFor(t, 5*time.Second, "lease attached to the data plane", func() bool { return dp.isAttached(lease) })

	// client -> server: a valid packet from the leased source is injected.
	pkt := ipv4Packet(lease, [4]byte{1, 1, 1, 1}, 17, []byte("hello-tun"))
	if err := sess.SendTun(pkt); err != nil {
		t.Fatalf("SendTun: %v", err)
	}
	waitFor(t, 5*time.Second, "packet injected", func() bool { return len(dp.injected()) == 1 })
	inj := dp.injected()[0]
	if inj.ip != lease || !bytes.Equal(inj.pkt, pkt) {
		t.Fatalf("injected ip=%v pkt=%x, want ip=%v pkt=%x", inj.ip, inj.pkt, lease, pkt)
	}

	// A packet with a foreign source is rejected and counted, not injected.
	bad := ipv4Packet([4]byte{10, 88, 0, 99}, [4]byte{1, 1, 1, 1}, 17, []byte("spoof"))
	if err := sess.SendTun(bad); err != nil {
		t.Fatalf("SendTun(spoof): %v", err)
	}
	// Garbage (too short) and a non-IPv4 header are counted as invalid.
	_ = sess.SendTun([]byte{1, 2, 3})
	nonV4 := make([]byte, 24)
	nonV4[0] = 0x65
	_ = sess.SendTun(nonV4)
	waitFor(t, 5*time.Second, "spoof/invalid counted", func() bool {
		c := srv.Counters()
		return c.RxSrcMismatch == 1 && c.RxInvalid == 2
	})
	if len(dp.injected()) != 1 {
		t.Fatalf("spoof/invalid packets reached the data plane: %d injects", len(dp.injected()))
	}
	if c := srv.Counters(); c.RxFrames != 4 || c.RxBytes == 0 {
		t.Fatalf("rx counters: %+v", c)
	}

	// server -> client: the data plane's deliver callback reaches the tun channel.
	gotCh := make(chan []byte, 4)
	sess.OnTun(func(p []byte) {
		select {
		case gotCh <- append([]byte(nil), p...):
		default:
		}
	})
	back := ipv4Packet([4]byte{1, 1, 1, 1}, lease, 17, []byte("reply-tun"))
	if !dp.deliver(lease, back) {
		t.Fatal("lease not attached; deliver failed")
	}
	select {
	case got := <-gotCh:
		if !bytes.Equal(got, back) {
			t.Fatalf("client got %x, want %x", got, back)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client did not receive the delivered packet")
	}
	waitFor(t, 2*time.Second, "tx counters", func() bool {
		c := srv.Counters()
		return c.TxFrames == 1 && c.TxBytes == uint64(len(back))
	})

	// Closing detaches immediately and, with a negative grace, frees the lease.
	_ = sess.Close()
	waitFor(t, 5*time.Second, "detach and release", func() bool {
		_, _, _, _ = dp.counts()
		return !dp.isAttached(lease) && dp.reservedCount() == 0
	})
	if _, rel, _, _ := dp.counts(); rel != 1 {
		t.Fatalf("release calls = %d, want 1", rel)
	}
	if c := l.Counters(); c.AuthOK != 1 || c.SessionsCreated != 1 {
		t.Fatalf("listener counters: %+v", c)
	}
}

// ---------------------------------------------------------------------------
// s-N stream to a local HTTP target: 32 MiB byte-exact

func TestStreamsHTTP32MiB(t *testing.T) {
	const size = 32 << 20
	payload := make([]byte, size)
	rand.New(rand.NewSource(20261229)).Read(payload)
	want := sha256.Sum256(payload)

	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(payload)
	}))
	defer hs.Close()
	target := strings.TrimPrefix(hs.URL, "http://")

	policy, err := netpolicy.New(true, nil)
	if err != nil {
		t.Fatalf("netpolicy.New: %v", err)
	}
	reg := newRegistry(t, map[string]string{"alice": testToken})
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.Streams = NewStreamDialer(policy, 1100-40)
		c.ResumeGrace = -1
	})
	sess, err := dialClient(t, l, "alice", testToken, nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer sess.Close()
	srv := waitSession(t, l, 5*time.Second)

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	st, err := sess.OpenStream(ctx, target)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target)
	if _, err := st.Write([]byte(req)); err != nil {
		t.Fatalf("stream write: %v", err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	type readResult struct {
		data []byte
		err  error
	}
	resCh := make(chan readResult, 1)
	go func() {
		b, err := io.ReadAll(st)
		resCh <- readResult{b, err}
	}()
	var resp []byte
	select {
	case r := <-resCh:
		if r.err != nil {
			t.Fatalf("stream read: %v (after %d bytes)", r.err, len(r.data))
		}
		resp = r.data
	case <-time.After(120 * time.Second):
		t.Fatal("timed out reading the 32 MiB response")
	}
	elapsed := time.Since(start)
	_ = st.Close()

	sep := bytes.Index(resp, []byte("\r\n\r\n"))
	if sep < 0 {
		t.Fatalf("no HTTP header terminator in %d bytes", len(resp))
	}
	head := string(resp[:sep])
	body := resp[sep+4:]
	if !strings.HasPrefix(head, "HTTP/1.1 200") {
		t.Fatalf("unexpected status line: %q", strings.SplitN(head, "\r\n", 2)[0])
	}
	if len(body) != size {
		t.Fatalf("body = %d bytes, want %d", len(body), size)
	}
	got := sha256.Sum256(body)
	if got != want {
		t.Fatalf("body sha256 = %x, want %x", got, want)
	}
	c := srv.Counters()
	// StreamBytesDown counts the whole HTTP response (headers + body).
	if c.StreamsOpened != 1 || c.StreamBytesDown != uint64(len(resp)) {
		t.Fatalf("stream counters: %+v (response %d bytes)", c, len(resp))
	}
	if c.StreamBytesUp != uint64(len(req)) {
		t.Fatalf("stream bytes up = %d, want %d", c.StreamBytesUp, len(req))
	}
	t.Logf("32 MiB over s-1 in %s (%.1f MiB/s)", elapsed, float64(size)/(1<<20)/elapsed.Seconds())
}

func TestStreamsPolicyAndErrors(t *testing.T) {
	// A strict policy denies 127.0.0.1: the open must fail with
	// destination_denied and be counted, not dialed.
	reg := newRegistry(t, map[string]string{"alice": testToken})
	strict := netpolicy.StrictPolicy()
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.Streams = NewStreamDialer(strict, 0)
		c.ResumeGrace = -1
	})
	sess, err := dialClient(t, l, "alice", testToken, nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer sess.Close()
	srv := waitSession(t, l, 5*time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := sess.OpenStream(ctx, "127.0.0.1:80"); err == nil {
		t.Fatal("OpenStream to a denied destination succeeded")
	} else {
		var se *StreamError
		if !errors.As(err, &se) || se.Code != "destination_denied" {
			t.Fatalf("OpenStream error = %v, want StreamError destination_denied", err)
		}
	}
	if _, err := sess.OpenStream(ctx, "no-port-here"); err == nil {
		t.Fatal("OpenStream with an invalid target succeeded")
	} else {
		var se *StreamError
		if !errors.As(err, &se) || se.Code != "invalid_target" {
			t.Fatalf("OpenStream error = %v, want StreamError invalid_target", err)
		}
	}
	// A dial to an allowed address that refuses the connection is dial_failed.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()
	allowPolicy, _ := netpolicy.New(true, nil)
	l2 := startListener(t, newRegistry(t, map[string]string{"alice": testToken}), func(c *ListenerConfig) {
		c.Streams = NewStreamDialer(allowPolicy, 0)
		c.ResumeGrace = -1
	})
	sess2, err := dialClient(t, l2, "alice", testToken, nil)
	if err != nil {
		t.Fatalf("Dial 2: %v", err)
	}
	defer sess2.Close()
	srv2 := waitSession(t, l2, 5*time.Second)
	if _, err := sess2.OpenStream(ctx, closedAddr); err == nil {
		t.Fatal("OpenStream to a closed port succeeded")
	} else {
		var se *StreamError
		if !errors.As(err, &se) || se.Code != "dial_failed" {
			t.Fatalf("OpenStream error = %v, want StreamError dial_failed", err)
		}
	}
	waitFor(t, 3*time.Second, "denied/failed counters", func() bool {
		c := srv.Counters()
		c2 := srv2.Counters()
		return c.StreamsDenied == 1 && c.StreamsFailed == 1 && c2.StreamsFailed == 1 && c.StreamsOpened == 0 && c2.StreamsOpened == 0
	})

	// A listener without a StreamOpener answers streams_unavailable.
	l3 := startListener(t, newRegistry(t, map[string]string{"alice": testToken}), nil)
	sess3, err := dialClient(t, l3, "alice", testToken, nil)
	if err != nil {
		t.Fatalf("Dial 3: %v", err)
	}
	defer sess3.Close()
	if _, err := sess3.OpenStream(ctx, "127.0.0.1:80"); err == nil {
		t.Fatal("OpenStream without a StreamOpener succeeded")
	} else {
		var se *StreamError
		if !errors.As(err, &se) || se.Code != "streams_unavailable" {
			t.Fatalf("OpenStream error = %v, want StreamError streams_unavailable", err)
		}
	}
}

// ---------------------------------------------------------------------------
// dns channel

// startTestDNSServer runs a tiny authoritative UDP DNS server:
// example.test A -> 93.184.216.34 (TTL 60); missing.test -> NXDOMAIN; anything
// else -> NOERROR with no answers.
func startTestDNSServer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("dns listen: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			name := strings.TrimSuffix(q.Name.String(), ".")
			rcode := dnsmessage.RCodeSuccess
			if name == "missing.test" {
				rcode = dnsmessage.RCodeNameError
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
				ID: h.ID, Response: true, RCode: rcode,
				RecursionDesired: h.RecursionDesired, RecursionAvailable: true,
			})
			b.EnableCompression()
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAnswers()
			if name == "example.test" && q.Type == dnsmessage.TypeA {
				_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}})
			}
			resp, err := b.Finish()
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestDNSChannelResolves(t *testing.T) {
	upstream := startTestDNSServer(t)
	reg := newRegistry(t, map[string]string{"alice": testToken})
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.Resolver = NewUpstreamResolver([]string{upstream})
		c.ResumeGrace = -1
	})
	sess, err := dialClient(t, l, "alice", testToken, nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer sess.Close()
	srv := waitSession(t, l, 5*time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	reply, err := sess.Resolve(ctx, "example.test", 1)
	if err != nil {
		t.Fatalf("Resolve A: %v", err)
	}
	if reply.RCode != 0 || len(reply.Answers) != 1 {
		t.Fatalf("Resolve A reply = %+v", reply)
	}
	a := reply.Answers[0]
	if a.Name != "example.test" || a.Type != 1 || a.TTL != 60 || a.Data != "93.184.216.34" {
		t.Fatalf("Resolve A answer = %+v", a)
	}
	// NXDOMAIN comes back as RCode 3, not as an error.
	nx, err := sess.Resolve(ctx, "missing.test", 1)
	if err != nil {
		t.Fatalf("Resolve NXDOMAIN: %v", err)
	}
	if nx.RCode != 3 || len(nx.Answers) != 0 {
		t.Fatalf("Resolve NXDOMAIN reply = %+v", nx)
	}
	// NOERROR with no answers (AAAA for a name with only an A record).
	empty, err := sess.Resolve(ctx, "example.test", 28)
	if err != nil {
		t.Fatalf("Resolve AAAA: %v", err)
	}
	if empty.RCode != 0 || len(empty.Answers) != 0 {
		t.Fatalf("Resolve AAAA reply = %+v", empty)
	}
	waitFor(t, 2*time.Second, "dns counters", func() bool {
		c := srv.Counters()
		return c.DNSQueries == 3 && c.DNSFailures == 0
	})

	// A listener without a resolver answers dns_unavailable.
	l2 := startListener(t, newRegistry(t, map[string]string{"alice": testToken}), nil)
	sess2, err := dialClient(t, l2, "alice", testToken, nil)
	if err != nil {
		t.Fatalf("Dial 2: %v", err)
	}
	defer sess2.Close()
	srv2 := waitSession(t, l2, 5*time.Second)
	rep, err := sess2.Resolve(ctx, "example.test", 1)
	if err == nil || !strings.Contains(err.Error(), "dns_unavailable") {
		t.Fatalf("Resolve without resolver: reply=%+v err=%v", rep, err)
	}
	if rep.RCode != 2 {
		t.Fatalf("rcode = %d, want 2", rep.RCode)
	}
	waitFor(t, 2*time.Second, "dns failure counter", func() bool {
		return srv2.Counters().DNSFailures == 1
	})
}

// ---------------------------------------------------------------------------
// AUTH failure cases: rejected and counted, nothing allocated

func TestAuthFailuresRejectedAndCounted(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken, "bob": testToken, "carol": testToken})
	reg.Revoke("carol") // revoked before it ever connects
	dp := newFakeDataPlane()
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.DataPlane = dp
		c.ResumeGrace = -1
	})

	cases := []struct {
		name           string
		clientID       string
		tweak          func(*DialConfig)
		wantCode       string
		closedOnRevoke bool
	}{
		{
			name:     "wrong_mac",
			clientID: "alice",
			tweak: func(c *DialConfig) {
				c.authMutate = func(r *AuthRequest) { r.MAC = strings.Repeat("00", 32) }
			},
			wantCode: "auth_failed",
		},
		{
			name:     "wrong_server_fingerprint",
			clientID: "alice",
			tweak: func(c *DialConfig) {
				c.authMutate = func(r *AuthRequest) { r.SrvFP = "sha-256 " + strings.Repeat("0", 64) }
			},
			wantCode: "auth_failed",
		},
		{
			name:     "wrong_client_fingerprint",
			clientID: "alice",
			tweak: func(c *DialConfig) {
				c.authMutate = func(r *AuthRequest) { r.CliFP = "sha-256 " + strings.Repeat("0", 64) }
			},
			wantCode: "auth_failed",
		},
		{
			// The ufrag is current (the credential window is 60 s, so a
			// 3-minute-old clock would not even resolve); only the AUTH
			// timestamp is stale.
			name:     "expired_timestamp",
			clientID: "alice",
			tweak: func(c *DialConfig) {
				c.authMutate = func(r *AuthRequest) { r.TS = time.Now().Add(-2 * time.Minute).Unix() }
			},
			wantCode: "auth_failed",
		},
		{
			name:     "wrong_client_id",
			clientID: "alice",
			tweak: func(c *DialConfig) {
				c.authMutate = func(r *AuthRequest) { r.ClientID = "mallory" }
			},
			wantCode: "client_mismatch",
		},
		{
			// Revoked after the session was created (between the STUN that
			// created it and the AUTH that would authenticate it): H4 makes
			// the registry hook close the live session immediately, so the
			// PeerConnection is torn down before (or while) AUTH arrives.
			name:     "revoked_after_session_created",
			clientID: "bob",
			tweak: func(c *DialConfig) {
				c.authMutate = func(r *AuthRequest) { reg.Revoke("bob") }
			},
			wantCode:       "revoked",
			closedOnRevoke: true,
		},
	}
	want := map[string]uint64{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sess, err := dialClient(t, l, tc.clientID, testToken, tc.tweak)
			if err == nil {
				_ = sess.Close()
				t.Fatalf("Dial succeeded, want %s rejection", tc.wantCode)
			}
			if tc.closedOnRevoke {
				// Either the session was already closed by the revocation hook
				// (the common case) or AUTH reached handleAuth first and was
				// rejected there with "revoked". Both are rejections; only the
				// second produces an auth_err to count.
				if !strings.Contains(err.Error(), "revoked") && !strings.Contains(err.Error(), "closed") {
					t.Fatalf("Dial error = %v, want revoked or closed", err)
				}
			} else {
				if !strings.Contains(err.Error(), tc.wantCode) {
					t.Fatalf("Dial error = %v, want it to mention %s", err, tc.wantCode)
				}
				want[tc.wantCode]++
			}
		})
	}
	// Every rejected session is closed shortly after its auth_err.
	waitFor(t, 5*time.Second, "rejected sessions closed", func() bool {
		c := l.Counters()
		return c.SessionsClosed == c.SessionsCreated && c.SessionsCreated == uint64(len(cases))
	})
	c := l.Counters()
	if c.AuthOK != 0 {
		t.Fatalf("AuthOK = %d, want 0", c.AuthOK)
	}
	if c.AuthFailed != want["auth_failed"] {
		t.Fatalf("AuthFailed = %d, want %d (by code: %v)", c.AuthFailed, want["auth_failed"], c.RejectedByCode)
	}
	for code, n := range want {
		if c.RejectedByCode[code] != n {
			t.Fatalf("RejectedByCode[%s] = %d, want %d (all: %v)", code, c.RejectedByCode[code], n, c.RejectedByCode)
		}
	}
	// The revocation case is racy by design (the hook closes the session,
	// possibly before AUTH is read), so it is counted at most once.
	if n := c.RejectedByCode["revoked"]; n > 1 {
		t.Fatalf("RejectedByCode[revoked] = %d, want <= 1", n)
	}
	// A client revoked before it connects never gets a session at all: its
	// ufrag does not resolve, so the STUN is counted as unknown and no
	// PeerConnection is created.
	before := l.Counters()
	if sess, err := dialClient(t, l, "carol", testToken, nil); err == nil {
		_ = sess.Close()
		t.Fatal("Dial succeeded for a client revoked before connect")
	}
	waitFor(t, 3*time.Second, "unknown ufrag counted", func() bool {
		return l.Counters().UnknownUfrag > before.UnknownUfrag
	})
	if after := l.Counters(); after.SessionsCreated != before.SessionsCreated {
		t.Fatalf("revoked client created a session: %d -> %d", before.SessionsCreated, after.SessionsCreated)
	}

	reserve, release, attach, inject := dp.counts()
	if reserve != 0 || release != 0 || attach != 0 || inject != 0 {
		t.Fatalf("a rejected AUTH touched the data plane: reserve=%d release=%d attach=%d inject=%d", reserve, release, attach, inject)
	}
	for _, s := range l.Sessions() {
		t.Fatalf("session %s still listed after rejection", s.ID())
	}
}

// ---------------------------------------------------------------------------
// no forwarding before AUTH_OK

func TestNoForwardingBeforeAuth(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	dp := newFakeDataPlane()
	opener := &fakeOpener{}
	resolver := &fakeResolver{}
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.DataPlane = dp
		c.Streams = opener
		c.Resolver = resolver
		c.AuthTimeout = 2 * time.Second
		c.ResumeGrace = -1
	})
	sess, err := dialClient(t, l, "alice", testToken, func(c *DialConfig) {
		c.skipAuth = true
	})
	if err != nil {
		t.Fatalf("Dial(skipAuth): %v", err)
	}
	defer sess.Close()
	if sess.Auth.Type != "" {
		t.Fatalf("skipAuth session got an AUTH_OK: %+v", sess.Auth)
	}
	srv := waitSession(t, l, 5*time.Second)
	if srv.Authed() {
		t.Fatal("server session authenticated without an AUTH message")
	}

	// 1. A tun packet that would be valid after AUTH.
	if err := sess.SendTun(ipv4Packet([4]byte{10, 88, 0, 10}, [4]byte{1, 1, 1, 1}, 17, []byte("before-auth"))); err != nil {
		t.Fatalf("SendTun: %v", err)
	}
	// 2. A stream open.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := sess.OpenStream(ctx, "127.0.0.1:80"); err == nil {
		t.Fatal("stream open succeeded before AUTH")
	} else {
		var se *StreamError
		if !errors.As(err, &se) || se.Code != "not_authenticated" {
			t.Fatalf("OpenStream error = %v, want StreamError not_authenticated", err)
		}
	}
	// 3. A DNS query (no reply before AUTH: the client's own deadline fires).
	dctx, dcancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer dcancel()
	if _, err := sess.Resolve(dctx, "example.test", 1); err == nil {
		t.Fatal("dns resolve succeeded before AUTH")
	}

	waitFor(t, 3*time.Second, "pre-auth traffic counted", func() bool {
		c := srv.Counters()
		return c.RxUnauthed >= 3
	})
	time.Sleep(200 * time.Millisecond)
	if reserve, release, attach, inject := dp.counts(); reserve != 0 || release != 0 || attach != 0 || inject != 0 {
		t.Fatalf("pre-AUTH traffic reached the data plane: reserve=%d release=%d attach=%d inject=%d", reserve, release, attach, inject)
	}
	if opener.calls.Load() != 0 || resolver.calls.Load() != 0 {
		t.Fatalf("pre-AUTH stream/dns reached the adapters: stream=%d dns=%d", opener.calls.Load(), resolver.calls.Load())
	}
	c := srv.Counters()
	if c.RxFrames != 0 || c.StreamsOpened != 0 || c.DNSQueries != 0 {
		t.Fatalf("pre-AUTH counters: %+v", c)
	}

	// The AUTH deadline then closes the session and is counted.
	waitFor(t, 6*time.Second, "auth_timeout counted and session closed", func() bool {
		lc := l.Counters()
		return lc.RejectedByCode["auth_timeout"] == 1 && lc.SessionsClosed == 1 && len(l.Sessions()) == 0
	})
	if reserve, _, attach, inject := dp.counts(); reserve != 0 || attach != 0 || inject != 0 {
		t.Fatalf("data plane touched after auth_timeout: reserve=%d attach=%d inject=%d", reserve, attach, inject)
	}
}

// ---------------------------------------------------------------------------
// resume: same lease after close (within grace), on live handover, expiry

func TestResumeSameLease(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	dp := newFakeDataPlane()
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.DataPlane = dp
		c.ResumeGrace = 800 * time.Millisecond
	})
	sess1, err := dialClient(t, l, "alice", testToken, nil)
	if err != nil {
		t.Fatalf("Dial 1: %v", err)
	}
	lease := mustIPv4(t, sess1.Auth.VPNIP)
	token := sess1.Auth.SessionToken
	if token == "" {
		t.Fatal("no session_token in AUTH_OK")
	}
	waitFor(t, 5*time.Second, "attached", func() bool { return dp.isAttached(lease) })

	// Close: detached at once, lease kept for the grace.
	_ = sess1.Close()
	waitFor(t, 5*time.Second, "detached but still reserved", func() bool {
		return !dp.isAttached(lease) && dp.isReserved(lease)
	})
	if _, rel, _, _ := dp.counts(); rel != 0 {
		t.Fatalf("lease released before the grace: release=%d", rel)
	}

	// Resume within the grace: same lease, fresh token, no new reservation. The
	// old session is gone, so slot 0 is free again; either slot would work.
	sess2, err := dialClient(t, l, "alice", testToken, func(c *DialConfig) { c.ResumeToken = token })
	if err != nil {
		t.Fatalf("Dial 2 (resume): %v", err)
	}
	if sess2.Auth.VPNIP != FormatIPv4(lease) {
		t.Fatalf("resumed vpn_ip = %q, want %q", sess2.Auth.VPNIP, FormatIPv4(lease))
	}
	// The resume token is rotated on every claim, so the token that travelled
	// on the old connection is spent.
	token2 := sess2.Auth.SessionToken
	if token2 == "" || token2 == token {
		t.Fatalf("resumed token = %q, want a fresh token (old %q)", token2, token)
	}
	if res, _, _, _ := dp.counts(); res != 1 {
		t.Fatalf("reserve calls = %d after resume, want 1", res)
	}
	waitFor(t, 5*time.Second, "resumed attach", func() bool { return dp.isAttached(lease) })
	if lc := l.Counters(); lc.ResumeHits != 1 {
		t.Fatalf("listener ResumeHits = %d, want 1", lc.ResumeHits)
	}
	// The resumed lease forwards again.
	gotCh := make(chan []byte, 4)
	sess2.OnTun(func(p []byte) {
		select {
		case gotCh <- append([]byte(nil), p...):
		default:
		}
	})
	back := ipv4Packet([4]byte{1, 1, 1, 1}, lease, 17, []byte("after-resume"))
	// The lease is attached as soon as AUTH is verified; the server-side tun
	// channel may still be completing its DCEP open for a few ms, and a packet
	// that arrives before it is open is dropped like any other. Keep offering
	// the packet until the client sees one.
	deadline := time.Now().Add(5 * time.Second)
	var got []byte
	for got == nil && time.Now().Before(deadline) {
		if !dp.deliver(lease, back) {
			t.Fatal("resumed lease not attached")
		}
		select {
		case got = <-gotCh:
		case <-time.After(50 * time.Millisecond):
		}
	}
	if got == nil {
		t.Fatal("resumed session did not receive delivered packet")
	}
	if !bytes.Equal(got, back) {
		t.Fatalf("client got %x", got)
	}

	// Live handover: a second session with the same token takes the lease over
	// while sess2 is still open; the old session is closed and nothing is freed.
	// The new session uses slot 1: same credentials window, different ufrag,
	// so the listener creates a new session instead of demuxing into sess2's.
	sess3, err := dialClient(t, l, "alice", testToken, func(c *DialConfig) { c.ResumeToken = token2; c.Slot = 1 })
	if err != nil {
		t.Fatalf("Dial 3 (handover): %v", err)
	}
	defer sess3.Close()
	if sess3.Auth.VPNIP != FormatIPv4(lease) {
		t.Fatalf("handover vpn_ip = %q, want %q", sess3.Auth.VPNIP, FormatIPv4(lease))
	}
	token3 := sess3.Auth.SessionToken
	if token3 == "" || token3 == token2 || token3 == token {
		t.Fatalf("handover token = %q, want a fresh token", token3)
	}
	if res, rel, _, _ := dp.counts(); res != 1 || rel != 0 {
		t.Fatalf("handover changed the pool: reserve=%d release=%d", res, rel)
	}
	waitFor(t, 5*time.Second, "one live session after handover", func() bool {
		ss := l.Sessions()
		return len(ss) == 1 && ss[0].ID() != "" && dp.isAttached(lease)
	})
	if lc := l.Counters(); lc.ResumeHits != 2 {
		t.Fatalf("listener ResumeHits = %d, want 2", lc.ResumeHits)
	}

	// Close sess3: the lease is freed only after the grace.
	_ = sess3.Close()
	waitFor(t, 5*time.Second, "detached after close", func() bool { return !dp.isAttached(lease) })
	if dp.isReserved(lease) {
		// Still inside the grace: expected. Wait for it to expire.
	}
	waitFor(t, 5*time.Second, "lease released after grace", func() bool { return !dp.isReserved(lease) })
	if _, rel, _, _ := dp.counts(); rel != 1 {
		t.Fatalf("release calls = %d, want 1", rel)
	}

	// An expired token is just a hint: the server ignores it and reserves a
	// fresh lease. (The pool is round-robin, so the address may well be the
	// same one that was just released; what proves the miss is the new
	// Reserve and the unchanged ResumeHits.)
	sess4, err := dialClient(t, l, "alice", testToken, func(c *DialConfig) { c.ResumeToken = token3; c.Slot = 2 })
	if err != nil {
		t.Fatalf("Dial 4 (expired token): %v", err)
	}
	defer sess4.Close()
	if res, _, _, _ := dp.counts(); res != 2 {
		t.Fatalf("reserve calls = %d, want 2", res)
	}
	lc := l.Counters()
	if lc.ResumeHits != 2 {
		t.Fatalf("ResumeHits = %d after an expired token, want 2", lc.ResumeHits)
	}
	// The expiry released the lease once and the expired token counted as a
	// miss (the state machine's two terminal counters).
	if lc.ResumeExpired != 1 {
		t.Fatalf("ResumeExpired = %d, want 1", lc.ResumeExpired)
	}
	if lc.ResumeMisses != 1 {
		t.Fatalf("ResumeMisses = %d, want 1", lc.ResumeMisses)
	}
}

// TestResumeTokenNotBoundToClient: a token presented by another client id is
// ignored (fresh lease) rather than handing over someone else's address.
func TestResumeTokenNotBoundToClient(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken, "carol": testToken})
	dp := newFakeDataPlane()
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.DataPlane = dp
		c.ResumeGrace = 5 * time.Second
	})
	sess1, err := dialClient(t, l, "alice", testToken, nil)
	if err != nil {
		t.Fatalf("Dial alice: %v", err)
	}
	lease := mustIPv4(t, sess1.Auth.VPNIP)
	token := sess1.Auth.SessionToken
	_ = sess1.Close()
	waitFor(t, 5*time.Second, "detached", func() bool { return !dp.isAttached(lease) })

	sess2, err := dialClient(t, l, "carol", testToken, func(c *DialConfig) { c.ResumeToken = token })
	if err != nil {
		t.Fatalf("Dial carol: %v", err)
	}
	defer sess2.Close()
	if sess2.Auth.VPNIP == FormatIPv4(lease) {
		t.Fatalf("carol resumed alice's lease %s with alice's token", FormatIPv4(lease))
	}
	lc := l.Counters()
	if lc.ResumeHits != 0 {
		t.Fatalf("ResumeHits = %d, want 0", lc.ResumeHits)
	}
	if lc.ResumeMisses != 1 {
		t.Fatalf("ResumeMisses = %d, want 1 (another client's token is a miss)", lc.ResumeMisses)
	}
}

// TestAuthOKMessageShape pins the JSON the client parses.
func TestAuthOKMessageShape(t *testing.T) {
	b, _ := json.Marshal(authOKMessage{Type: "auth_ok", SessionID: "x", VPNIP: "10.88.0.10", MTU: 1100, DNS: "10.88.0.1", SessionToken: hex.EncodeToString(make([]byte, 16))})
	var ok AuthOK
	if err := json.Unmarshal(b, &ok); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if ok.Type != "auth_ok" || ok.VPNIP != "10.88.0.10" || len(ok.SessionToken) != 32 {
		t.Fatalf("auth_ok shape: %+v", ok)
	}
}
