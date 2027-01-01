package webrtc

import (
	"bytes"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/smarttun"
)

// TestSmartTunHandshakes runs a real client/server pair for every Smart TUN
// strategy, with the DTLS handshake MTU set to 64 on both ends, and checks
// that the session authenticates and the tun channel works in both
// directions. The server uses the unmodified listener code: pion/dtls
// reassembles the fragments, in reverse order for disorder.
func TestSmartTunHandshakes(t *testing.T) {
	for _, strategy := range []smarttun.Strategy{
		smarttun.StrategySplit,
		smarttun.StrategyDisorder,
		smarttun.StrategyFake,
		smarttun.StrategyJunk,
	} {
		t.Run(string(strategy), func(t *testing.T) {
			reg := newRegistry(t, map[string]string{"alice": testToken})
			gotTun := make(chan []byte, 16)
			l := startListener(t, reg, func(c *ListenerConfig) {
				c.HandshakeMTU = smarttun.DefaultHandshakeMTU
				c.OnTunMessage = func(_ *ServerSession, p []byte) {
					select {
					case gotTun <- append([]byte(nil), p...):
					default:
					}
				}
			})
			cfg := smarttun.Config{
				Strategy:     strategy,
				HandshakeMTU: smarttun.DefaultHandshakeMTU,
				FakeTTL:      smarttun.DefaultFakeTTL,
				JunkCount:    2,
			}
			// The fake ClientHello is sent with a low TTL so that it expires before
			// the server. On loopback nothing expires, so a relay in front of the
			// listener drops the first client handshake datagram (the fake) to
			// model that; the real handshake that follows must still work.
			relay := startRecordingRelay(t, l.Addr().String(), strategy == smarttun.StrategyFake)
			sess, err := dialClient(t, l, "alice", testToken, func(d *DialConfig) {
				d.Endpoint = Endpoint{Addr: "127.0.0.1", Port: relay.port(), Fingerprint: l.Identity().Fingerprint}
				d.DTLSMimicry = true
				d.ClientHelloProfile = "auto"
				d.SmartTun = &cfg
			})
			if err != nil {
				t.Fatalf("Dial with Smart TUN %s: %v", strategy, err)
			}
			defer sess.Close()
			if sess.Auth.VPNIP == "" {
				t.Fatalf("not authenticated: %+v", sess.Auth)
			}
			// client -> server over the tun channel.
			pkt := ipv4Packet([4]byte{10, 88, 0, 2}, [4]byte{10, 88, 0, 1}, 17, []byte("smart tun payload"))
			if err := sess.SendTun(pkt); err != nil {
				t.Fatalf("SendTun: %v", err)
			}
			select {
			case got := <-gotTun:
				if !bytes.Equal(got, pkt) {
					t.Fatalf("server got %x, want %x", got, pkt)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("server did not receive the tun packet in %s mode", strategy)
			}
			// server -> client over the tun channel.
			srv := waitSession(t, l, 5*time.Second)
			gotBack := make(chan []byte, 1)
			sess.OnTun(func(p []byte) {
				select {
				case gotBack <- append([]byte(nil), p...):
				default:
				}
			})
			back := ipv4Packet([4]byte{10, 88, 0, 1}, [4]byte{10, 88, 0, 2}, 17, []byte("pong"))
			if err := srv.SendTun(back); err != nil {
				t.Fatalf("server SendTun: %v", err)
			}
			select {
			case got := <-gotBack:
				if !bytes.Equal(got, back) {
					t.Fatalf("client got %x, want %x", got, back)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("client did not receive the tun packet in %s mode", strategy)
			}
		})
	}
}

// TestSmartTunServerHandshakeMTUFragments checks that the server-side
// HandshakeMTU makes the server's own handshake flight leave as several
// small datagrams, and that a plain client (no Smart TUN, default handshake
// MTU) reassembles them. A recording UDP relay sits between client and
// server to count the server->client datagrams during the handshake.
func TestSmartTunServerHandshakeMTUFragments(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.HandshakeMTU = smarttun.DefaultHandshakeMTU
	})
	relay := startRecordingRelay(t, l.Addr().String(), false)
	// Dial through the relay with a plain client.
	sess, err := dialClient(t, l, "alice", testToken, func(d *DialConfig) {
		d.Endpoint = Endpoint{Addr: "127.0.0.1", Port: relay.port(), Fingerprint: l.Identity().Fingerprint}
		d.DTLSMimicry = true
		d.ClientHelloProfile = "auto"
	})
	if err != nil {
		t.Fatalf("Dial through relay: %v", err)
	}
	defer sess.Close()
	if sess.Auth.VPNIP == "" {
		t.Fatalf("client did not authenticate: %+v", sess.Auth)
	}
	down := relay.serverDatagrams()
	// With the default 1200 MTU the server flight is a handful of
	// datagrams; with 64 it must be clearly more, and the largest DTLS
	// handshake datagram must be small.
	hs := 0
	maxLen := 0
	for _, d := range down {
		if isHandshakeDatagram(d) {
			hs++
			if len(d) > maxLen {
				maxLen = len(d)
			}
		}
	}
	if hs < 8 {
		t.Fatalf("server handshake left as %d handshake datagrams, want many small ones (MTU 64)", hs)
	}
	if maxLen > smarttun.DefaultHandshakeMTU+64 {
		t.Fatalf("largest server handshake datagram = %d bytes, want small fragments", maxLen)
	}
}

// TestSmartTunFakeAndJunkDoNotDisturbServer: the fake and junk datagrams
// reach the server's UDPMux; they must be dropped quietly: no session
// created, no unknown-ufrag counted, no panic, and the real handshake that
// follows still works.
func TestSmartTunFakeAndJunkDoNotDisturbServer(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	l := startListener(t, reg, nil)
	// Send junk and a fake ClientHello to the server before any handshake.
	junk := make([]byte, 120)
	for i := range junk {
		junk[i] = byte(0x80 + i%0x40)
	}
	fake := smarttun.SyntheticClientHello()
	uc, err := net.Dial("udp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	for _, d := range [][]byte{junk, junk, fake} {
		if _, err := uc.Write(d); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(150 * time.Millisecond)
	if got := l.Counters().SessionsCreated; got != 0 {
		t.Fatalf("junk/fake created %d sessions, want 0", got)
	}
	if got := l.UnknownUfrags(); got != 0 {
		t.Fatalf("junk/fake counted as unknown ufrag: %d", got)
	}
	// The server still accepts a normal session.
	cfg := smarttun.Config{Strategy: smarttun.StrategyFake, HandshakeMTU: smarttun.DefaultHandshakeMTU, FakeTTL: 4, JunkCount: 3}
	relay := startRecordingRelay(t, l.Addr().String(), true)
	sess, err := dialClient(t, l, "alice", testToken, func(d *DialConfig) {
		d.Endpoint = Endpoint{Addr: "127.0.0.1", Port: relay.port(), Fingerprint: l.Identity().Fingerprint}
		d.DTLSMimicry = true
		d.ClientHelloProfile = "auto"
		d.SmartTun = &cfg
	})
	if err != nil {
		t.Fatalf("Dial after junk/fake: %v", err)
	}
	defer sess.Close()
	if sess.Auth.VPNIP == "" {
		t.Fatal("session not authenticated")
	}
}

// TestSmartFakeProviderIsBrowserHello checks that the fake payload built
// from the captured browser fingerprints is a valid DTLS 1.2 ClientHello
// record, not the synthetic fallback.
func TestSmartFakeProviderIsBrowserHello(t *testing.T) {
	for _, profile := range []string{"auto", "chrome", "firefox"} {
		fp := smartFakeProvider(profile)
		rec := fp()
		if len(rec) < 60 {
			t.Fatalf("%s fake length = %d, too short", profile, len(rec))
		}
		if rec[0] != 22 || rec[1] != 0xfe || rec[2] != 0xfd {
			t.Fatalf("%s fake is not a DTLS 1.2 handshake record: % x", profile, rec[:3])
		}
		// The record length field matches.
		if int(rec[11])<<8|int(rec[12]) != len(rec)-13 {
			t.Fatalf("%s fake record length mismatch", profile)
		}
		if bytes.Equal(rec, smarttun.SyntheticClientHello()) {
			t.Fatalf("%s fake is the synthetic fallback", profile)
		}
	}
}

func TestSmartTunOffIsPlainTUN(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	l := startListener(t, reg, nil)
	cfg := smarttun.Config{Strategy: smarttun.StrategyOff}
	sess, err := dialClient(t, l, "alice", testToken, func(d *DialConfig) { d.SmartTun = &cfg })
	if err != nil {
		t.Fatalf("Dial with off: %v", err)
	}
	defer sess.Close()
	if sess.Auth.VPNIP == "" {
		t.Fatal("off session not authenticated")
	}
}

// isHandshakeDatagram reports whether b looks like a DTLS handshake record.
func isHandshakeDatagram(b []byte) bool {
	return len(b) >= 13 && b[0] == 22 && b[1] == 0xfe && (b[2] == 0xfd || b[2] == 0xfc)
}

// recordingRelay is a UDP relay that records every server->client datagram
// and forwards all datagrams unchanged in both directions. dropFirstHS, when
// set, drops the first client->server DTLS handshake datagram (the low-TTL
// fake ClientHello) instead of forwarding it.
type recordingRelay struct {
	clientConn  *net.UDPConn // faces the client
	serverConn  *net.UDPConn // faces the server
	serverAddr  *net.UDPAddr
	clientAddr  atomic.Pointer[net.UDPAddr]
	dropFirstHS bool
	mu          sync.Mutex
	down        [][]byte
}

func startRecordingRelay(t *testing.T, target string, dropFirstHS bool) *recordingRelay {
	t.Helper()
	serverAddr, err := net.ResolveUDPAddr("udp4", target)
	if err != nil {
		t.Fatalf("resolve relay target: %v", err)
	}
	clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("relay client socket: %v", err)
	}
	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		_ = clientConn.Close()
		t.Fatalf("relay server socket: %v", err)
	}
	r := &recordingRelay{clientConn: clientConn, serverConn: serverConn, serverAddr: serverAddr, dropFirstHS: dropFirstHS}
	go func() {
		buf := make([]byte, 65535)
		dropped := false
		for {
			n, from, err := clientConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			r.clientAddr.Store(from)
			if r.dropFirstHS && !dropped && isHandshakeDatagram(buf[:n]) {
				dropped = true
				continue
			}
			_, _ = serverConn.WriteToUDP(buf[:n], serverAddr)
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, _, err := serverConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			r.mu.Lock()
			r.down = append(r.down, append([]byte(nil), buf[:n]...))
			r.mu.Unlock()
			if to := r.clientAddr.Load(); to != nil {
				_, _ = clientConn.WriteToUDP(buf[:n], to)
			}
		}
	}()
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	})
	return r
}

func (r *recordingRelay) port() int {
	return r.clientConn.LocalAddr().(*net.UDPAddr).Port
}

func (r *recordingRelay) serverDatagrams() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([][]byte(nil), r.down...)
}
