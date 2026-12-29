package webrtc

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/netpolicy"
	"github.com/upn-network/upn/core/go/internal/transportiface"
)

// icmpEchoReplyTo turns an IPv4 ICMP echo request into the echo reply the
// kernel would send back.
func icmpEchoReplyTo(req []byte) []byte {
	ihl := int(req[0]&0x0f) * 4
	icmp := append([]byte(nil), req[ihl:]...)
	icmp[0] = 0
	icmp[1] = 0
	icmp[2], icmp[3] = 0, 0
	binary.BigEndian.PutUint16(icmp[2:4], checksum16(icmp))
	out := make([]byte, 20+len(icmp))
	out[0] = 0x45
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	binary.BigEndian.PutUint16(out[4:6], binary.BigEndian.Uint16(req[4:6]))
	out[8] = 64
	out[9] = 1
	copy(out[12:16], req[16:20])
	copy(out[16:20], req[12:16])
	binary.BigEndian.PutUint16(out[10:12], checksum16(out[:20]))
	copy(out[20:], icmp)
	return out
}

// startICMPResponder plays the server kernel for the fake data plane: every
// ICMP echo request the session injects for ip is answered with an echo reply
// delivered back to the session.
func startICMPResponder(t *testing.T, dp *fakeDataPlane, ip [4]byte) (stop func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		seen := 0
		for {
			select {
			case <-done:
				return
			default:
			}
			inj := dp.injected()
			for ; seen < len(inj); seen++ {
				pkt := inj[seen].pkt
				if inj[seen].ip != ip || len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 1 || pkt[20] != 8 {
					continue
				}
				if reply := icmpEchoReplyTo(pkt); reply != nil {
					dp.deliver(ip, reply)
				}
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	var once bool
	return func() {
		if !once {
			once = true
			close(done)
		}
	}
}

func testListenerWithDataPlane(t *testing.T, hooks func(*ListenerConfig)) (*Listener, *fakeDataPlane) {
	t.Helper()
	dp := newFakeDataPlane()
	reg := newRegistry(t, map[string]string{"alice": testToken})
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.DataPlane = dp
		if hooks != nil {
			hooks(c)
		}
	})
	return l, dp
}

func clientWithShortTimeouts() func(*DialConfig) {
	return func(c *DialConfig) {
		c.Timeouts = Timeouts{Keepalive: 500 * time.Millisecond, Disconnected: 1 * time.Second, Failed: 2 * time.Second}
	}
}

func TestClientProbeSucceedsThroughDataPlaneAndCounts(t *testing.T) {
	l, dp := testListenerWithDataPlane(t, nil)
	sess, err := dialClient(t, l, "alice", testToken, clientWithShortTimeouts())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer sess.Close()
	ip := mustIPv4(t, sess.Auth.VPNIP)
	stop := startICMPResponder(t, dp, ip)
	defer stop()

	info := sess.Info()
	if info.SessionID == "" || info.VPNIP != sess.Auth.VPNIP {
		t.Fatalf("info: %+v", info)
	}
	if info.Gateway != fmt.Sprintf("%d.%d.%d.1", ip[0], ip[1], ip[2]) {
		t.Fatalf("gateway = %q for %s", info.Gateway, sess.Auth.VPNIP)
	}
	if info.ResumeToken == "" {
		t.Fatal("info has no resume token")
	}
	if want := net.JoinHostPort(l.Endpoint().Addr, fmt.Sprint(l.Endpoint().Port)); info.Endpoint != want {
		t.Fatalf("endpoint = %q, want %q", info.Endpoint, want)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := sess.Probe(ctx)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if res.Target != info.Gateway || res.RTTMs <= 0 || res.Attempts < 1 || res.Bytes < 28 {
		t.Fatalf("probe result: %+v", res)
	}
	st := sess.Stats()
	if st.Transport != "webrtc" || st.ProbesSent < 1 || st.ProbesOK != 1 || st.ProbesFailed != 0 {
		t.Fatalf("probe counters: %+v", st)
	}
	if st.TunTxFrames < 1 || st.TunTxBytes == 0 || st.TunRxFrames < 1 || st.TunRxBytes == 0 {
		t.Fatalf("tun counters: %+v", st)
	}
	if st.LastProbeRTTMs <= 0 || st.SessionAgeMs <= 0 || st.VPNIP != sess.Auth.VPNIP || st.SessionID != sess.Auth.SessionID {
		t.Fatalf("stats identity/rtt: %+v", st)
	}

	// Ping on ctrl: the server answers pong only for an authenticated session.
	pingCtx, pingCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer pingCancel()
	rtt, err := sess.Ping(pingCtx)
	if err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if rtt <= 0 {
		t.Fatalf("ping rtt = %v", rtt)
	}
	st = sess.Stats()
	if st.CtrlPings != 1 || st.CtrlPongs < 1 || st.LastCtrlRTTMs <= 0 {
		t.Fatalf("ctrl counters: %+v", st)
	}
}

func TestClientProbeFailsWhenDataPlaneIsSilent(t *testing.T) {
	l, _ := testListenerWithDataPlane(t, nil)
	sess, err := dialClient(t, l, "alice", testToken, clientWithShortTimeouts())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer sess.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	if _, err := sess.Probe(ctx); err == nil {
		t.Fatal("Probe succeeded with no data-plane reply")
	}
	st := sess.Stats()
	if st.ProbesOK != 0 || st.ProbesFailed < 1 || st.ProbesSent < 1 {
		t.Fatalf("probe counters: %+v", st)
	}
	// It retried until the context expired.
	if st.ProbesSent < 2 {
		t.Fatalf("probe did not retry: sent=%d", st.ProbesSent)
	}
}

func TestClientDoneFiresWhenServerClosesSession(t *testing.T) {
	l, _ := testListenerWithDataPlane(t, nil)
	sess, err := dialClient(t, l, "alice", testToken, clientWithShortTimeouts())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer sess.Close()
	select {
	case <-sess.Done():
		t.Fatal("Done closed while the session is healthy")
	default:
	}
	srv := waitSession(t, l, 3*time.Second)
	if err := srv.Close(); err != nil {
		t.Fatalf("server close: %v", err)
	}
	select {
	case <-sess.Done():
	case <-time.After(8 * time.Second):
		t.Fatal("client Done did not fire after the server session closed")
	}
	// Counters remain readable after the session died.
	if st := sess.Stats(); st.SessionID != sess.Auth.SessionID {
		t.Fatalf("stats after close: %+v", st)
	}
}

func TestTransportConnectStagesAndAdapter(t *testing.T) {
	policy, err := netpolicy.New(true, nil)
	if err != nil {
		t.Fatal(err)
	}
	l, dp := testListenerWithDataPlane(t, func(c *ListenerConfig) {
		c.Streams = NewStreamDialer(policy, 1100-40)
		c.Resolver = &fakeResolver{}
	})
	ep := l.Endpoint()

	// A local TCP echo target for the s-N stream.
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	target := targetLn.Addr().String()

	tr := &Transport{Dial: DialConfig{IncludeLoopback: true, Timeouts: Timeouts{Keepalive: 500 * time.Millisecond, Disconnected: 1 * time.Second, Failed: 2 * time.Second}}}
	if tr.Name() != "webrtc" {
		t.Fatalf("Name() = %q", tr.Name())
	}
	var stages []string
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ts, err := tr.Connect(ctx, transportiface.SessionConfig{
		Endpoints: []transportiface.Endpoint{{Address: ep.Addr, Port: ep.Port, Fingerprint: ep.Fingerprint}},
		ClientID:  "alice",
		AuthToken: testToken,
		MTU:       1100,
		OnStage:   func(s string) { stages = append(stages, s) },
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer ts.Close()
	wantStages := []string{"endpoint_reachable", "session_establishing", "authenticated", "tun_open"}
	if strings.Join(stages, ",") != strings.Join(wantStages, ",") {
		t.Fatalf("stages = %v, want %v", stages, wantStages)
	}

	info := ts.Info()
	if info.VPNIP == "" || info.Endpoint != net.JoinHostPort(ep.Addr, fmt.Sprint(ep.Port)) {
		t.Fatalf("info: %+v", info)
	}
	if st := ts.Stats(); st.Transport != "webrtc" || st.SessionID != info.SessionID {
		t.Fatalf("stats: %+v", st)
	}

	// tun channel adapter: OnPacket receives what the data plane delivers and
	// Send hands the packet to InjectClientPacket.
	got := make(chan []byte, 4)
	ts.Tun().OnPacket(func(p []byte) { got <- append([]byte(nil), p...) })
	ip := mustIPv4(t, info.VPNIP)
	// The server drops tun packets whose source is not the session's lease.
	pkt := ipv4Packet(ip, [4]byte{10, 88, 0, 1}, 17, []byte("adapter-test"))
	if err := ts.Tun().Send(pkt); err != nil {
		t.Fatalf("tun send: %v", err)
	}
	waitFor(t, 3*time.Second, "server injected packet", func() bool {
		for _, in := range dp.injected() {
			if bytes.HasSuffix(in.pkt, []byte("adapter-test")) {
				return true
			}
		}
		return false
	})
	if !dp.deliver(ip, ipv4Packet(ip, [4]byte{10, 88, 0, 1}, 17, []byte("reply-test"))) {
		t.Fatal("data plane has no deliver callback for the lease")
	}
	select {
	case p := <-got:
		if !bytes.HasSuffix(p, []byte("reply-test")) {
			t.Fatalf("tun callback got %q", p)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("tun OnPacket callback not called")
	}

	// Resolve through the dns channel adapter.
	ips, err := ts.Resolve(ctx, "example.test", 1)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(ips) != 1 || ips[0].String() != "192.0.2.1" {
		t.Fatalf("Resolve = %v", ips)
	}

	// OpenStream returns a Stream with CloseWrite/Reset; an echo round trip
	// proves it carries bytes both ways.
	stream, err := ts.OpenStream(ctx, target)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	if _, err := stream.Write([]byte("ping over s-N")); err != nil {
		t.Fatalf("stream write: %v", err)
	}
	if err := stream.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	back, err := io.ReadAll(stream)
	if err != nil {
		t.Fatalf("stream read: %v", err)
	}
	if string(back) != "ping over s-N" {
		t.Fatalf("echo = %q", back)
	}
	_ = stream.Close()

	// Probe works through the adapter too.
	stop := startICMPResponder(t, dp, ip)
	defer stop()
	if _, err := ts.Probe(ctx); err != nil {
		t.Fatalf("Probe via adapter: %v", err)
	}

	// Close closes Done.
	if err := ts.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-ts.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("Done not closed after Close")
	}
}

func TestTransportConnectTriesNextEndpoint(t *testing.T) {
	l, _ := testListenerWithDataPlane(t, nil)
	ep := l.Endpoint()
	// An unused UDP port: nothing answers STUN there.
	dead, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	deadPort := dead.LocalAddr().(*net.UDPAddr).Port
	_ = dead.Close()

	tr := &Transport{Dial: DialConfig{IncludeLoopback: true}, AttemptTimeout: 900 * time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ts, err := tr.Connect(ctx, transportiface.SessionConfig{
		Endpoints: []transportiface.Endpoint{
			{Address: "127.0.0.1", Port: deadPort, Fingerprint: ep.Fingerprint},
			{Address: ep.Addr, Port: ep.Port, Fingerprint: ep.Fingerprint},
		},
		ClientID:    "alice",
		AuthToken:   testToken,
		MTU:         1100,
		AuthTimeout: 600 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Connect with fallback endpoint: %v", err)
	}
	defer ts.Close()
	if info := ts.Info(); !strings.HasSuffix(info.Endpoint, fmt.Sprint(ep.Port)) {
		t.Fatalf("connected to %q, want the live endpoint", info.Endpoint)
	}
}

func TestTransportConnectRejectsBadToken(t *testing.T) {
	l, _ := testListenerWithDataPlane(t, nil)
	ep := l.Endpoint()
	tr := &Transport{Dial: DialConfig{IncludeLoopback: true}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := tr.Connect(ctx, transportiface.SessionConfig{
		Endpoints:   []transportiface.Endpoint{{Address: ep.Addr, Port: ep.Port, Fingerprint: ep.Fingerprint}},
		ClientID:    "alice",
		AuthToken:   "ffffffffffffffffffffffffffffffffffffffffffffffff", // wrong token
		MTU:         1100,
		AuthTimeout: 1 * time.Second,
	})
	if err == nil {
		t.Fatal("Connect accepted a wrong auth token")
	}
	if !strings.Contains(err.Error(), "auth") && !strings.Contains(err.Error(), "failed") {
		t.Fatalf("unexpected error: %v", err)
	}
}
