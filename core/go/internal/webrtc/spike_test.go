package webrtc

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pion "github.com/pion/webrtc/v4"
)

// lossShim is a two-socket UDP relay on 127.0.0.1 that drops a fixed fraction
// of datagrams in each direction, seeded so failures are reproducible. It sits
// between the client and the listener: the client's endpoint points at the
// shim's front socket, the shim forwards to the listener from its back socket.
type lossShim struct {
	front    *net.UDPConn
	back     *net.UDPConn
	fwdDrop  float64
	backDrop float64

	mu     sync.Mutex
	client *net.UDPAddr

	fwdSent, fwdDropped, backSent, backDropped atomic.Uint64

	closeOnce sync.Once
	closed    chan struct{}
	wg        sync.WaitGroup
}

func newLossShim(t *testing.T, target *net.UDPAddr, fwdDrop, backDrop float64) *lossShim {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("shim front: %v", err)
	}
	back, err := net.DialUDP("udp4", nil, target)
	if err != nil {
		_ = front.Close()
		t.Fatalf("shim back: %v", err)
	}
	for _, c := range []*net.UDPConn{front, back} {
		_ = c.SetReadBuffer(4 << 20)
		_ = c.SetWriteBuffer(4 << 20)
	}
	sh := &lossShim{
		front: front, back: back,
		fwdDrop: fwdDrop, backDrop: backDrop,
		closed: make(chan struct{}),
	}
	sh.wg.Add(2)
	go sh.loopFront(rand.New(rand.NewSource(1)))
	go sh.loopBack(rand.New(rand.NewSource(2)))
	t.Cleanup(sh.Close)
	return sh
}

func (s *lossShim) Port() int { return s.front.LocalAddr().(*net.UDPAddr).Port }

func (s *lossShim) Close() {
	s.closeOnce.Do(func() {
		close(s.closed)
		_ = s.front.Close()
		_ = s.back.Close()
		s.wg.Wait()
	})
}

func (s *lossShim) loopFront(rng *rand.Rand) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, from, err := s.front.ReadFromUDP(buf)
		if err != nil {
			return
		}
		s.mu.Lock()
		s.client = from
		s.mu.Unlock()
		if rng.Float64() < s.fwdDrop {
			s.fwdDropped.Add(1)
			continue
		}
		s.fwdSent.Add(1)
		_, _ = s.back.Write(buf[:n])
	}
}

func (s *lossShim) loopBack(rng *rand.Rand) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, err := s.back.Read(buf)
		if err != nil {
			return
		}
		s.mu.Lock()
		to := s.client
		s.mu.Unlock()
		if to == nil {
			continue
		}
		if rng.Float64() < s.backDrop {
			s.backDropped.Add(1)
			continue
		}
		s.backSent.Add(1)
		_, _ = s.front.WriteToUDP(buf[:n], to)
	}
}

// rxTracker counts packets of a sequence-numbered stream and detects duplicates
// and arrival gaps.
type rxTracker struct {
	mu     sync.Mutex
	seen   map[uint32]int
	dups   int
	first  time.Time
	last   time.Time
	maxGap time.Duration
	count  int
}

func newRxTracker() *rxTracker { return &rxTracker{seen: make(map[uint32]int)} }

func (r *rxTracker) record(seq uint32) {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen[seq]++
	if r.seen[seq] > 1 {
		r.dups++
	}
	if r.first.IsZero() {
		r.first = now
	} else if gap := now.Sub(r.last); gap > r.maxGap {
		r.maxGap = gap
	}
	r.last = now
	r.count++
}

func (r *rxTracker) snapshot() (unique, dups int, maxGap time.Duration, count int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.seen), r.dups, r.maxGap, r.count
}

// waitStable waits until the packet count has not changed for quiet, or the
// deadline passes, and returns the elapsed time since the first packet.
func (r *rxTracker) waitStable(quiet, deadline time.Duration) time.Duration {
	start := time.Now()
	lastCount := -1
	lastChange := time.Now()
	for {
		_, _, _, c := r.snapshot()
		if c != lastCount {
			lastCount = c
			lastChange = time.Now()
		}
		if c > 0 && time.Since(lastChange) >= quiet {
			break
		}
		if time.Since(start) > deadline {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.first.IsZero() {
		return 0
	}
	return r.last.Sub(r.first)
}

func TestLossShimTun(t *testing.T) {
	const (
		packets  = 2000
		pktSize  = 1000
		dropRate = 0.01
	)
	reg := newRegistry(t, map[string]string{"alice": testToken})

	srvRx := newRxTracker()
	tunCh := make(chan *ServerSession, 1)
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.OnTun = func(s *ServerSession) {
			select {
			case tunCh <- s:
			default:
			}
		}
		c.OnTunMessage = func(_ *ServerSession, p []byte) {
			if len(p) >= 4 {
				srvRx.record(binary.BigEndian.Uint32(p[:4]))
			}
		}
	})
	shim := newLossShim(t, l.Addr(), dropRate, dropRate)
	ep := l.Endpoint()
	ep.Port = shim.Port()

	start := time.Now()
	sess, err := dialClient(t, l, "alice", testToken, func(d *DialConfig) {
		d.Endpoint = ep
		d.AuthTimeout = 15 * time.Second
	})
	if err != nil {
		t.Fatalf("Dial through shim: %v", err)
	}
	defer sess.Close()
	t.Logf("session established through 1%% loss shim in %s", time.Since(start))
	var srv *ServerSession
	select {
	case srv = <-tunCh:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not report the tun channel")
	}

	mk := func(i int) []byte {
		p := make([]byte, pktSize)
		binary.BigEndian.PutUint32(p[:4], uint32(i))
		for j := 4; j < pktSize; j++ {
			p[j] = byte(i*31 + j)
		}
		return p
	}

	// client -> server: unreliable/unordered, so the shim's drops are visible.
	sendStart := time.Now()
	for i := 0; i < packets; i++ {
		p := mk(i)
		for {
			err := sess.SendTun(p)
			if err == nil {
				break
			}
			if errors.Is(err, ErrBackpressure) {
				time.Sleep(200 * time.Microsecond)
				continue
			}
			t.Fatalf("client SendTun %d: %v", i, err)
		}
	}
	elapsed := srvRx.waitStable(700*time.Millisecond, 30*time.Second)
	unique, dups, maxGap, _ := srvRx.snapshot()
	lost := packets - unique
	lossPct := 100 * float64(lost) / packets
	t.Logf("client->server: sent %d unique %d lost %d (%.2f%%) dups %d maxGap %s stream %s wall %s",
		packets, unique, lost, lossPct, dups, maxGap, elapsed, time.Since(sendStart))
	if dups != 0 {
		t.Errorf("client->server: %d duplicate packets on an unordered/no-retransmit channel", dups)
	}
	if lossPct < 0.2 || lossPct > 5.0 {
		t.Errorf("client->server: loss %.2f%% outside the expected range for a 1%% shim", lossPct)
	}
	if elapsed > 20*time.Second {
		t.Errorf("client->server: stream took %s to drain (stall)", elapsed)
	}
	if maxGap > 5*time.Second {
		t.Errorf("client->server: %s gap between packets (stall)", maxGap)
	}

	// server -> client, same pattern.
	cliRx := newRxTracker()
	sess.OnTun(func(p []byte) {
		if len(p) >= 4 {
			cliRx.record(binary.BigEndian.Uint32(p[:4]))
		}
	})
	sendStart = time.Now()
	for i := 0; i < packets; i++ {
		p := mk(i)
		for {
			err := srv.SendTun(p)
			if err == nil {
				break
			}
			if errors.Is(err, ErrBackpressure) {
				time.Sleep(200 * time.Microsecond)
				continue
			}
			t.Fatalf("server SendTun %d: %v", i, err)
		}
	}
	elapsed = cliRx.waitStable(700*time.Millisecond, 30*time.Second)
	unique, dups, maxGap, _ = cliRx.snapshot()
	lost = packets - unique
	lossPct = 100 * float64(lost) / packets
	t.Logf("server->client: sent %d unique %d lost %d (%.2f%%) dups %d maxGap %s stream %s wall %s",
		packets, unique, lost, lossPct, dups, maxGap, elapsed, time.Since(sendStart))
	if dups != 0 {
		t.Errorf("server->client: %d duplicate packets on an unordered/no-retransmit channel", dups)
	}
	if lossPct < 0.2 || lossPct > 5.0 {
		t.Errorf("server->client: loss %.2f%% outside the expected range for a 1%% shim", lossPct)
	}
	if elapsed > 20*time.Second {
		t.Errorf("server->client: stream took %s to drain (stall)", elapsed)
	}
	if maxGap > 5*time.Second {
		t.Errorf("server->client: %s gap between packets (stall)", maxGap)
	}

	t.Logf("shim counters: fwd sent=%d dropped=%d, back sent=%d dropped=%d",
		shim.fwdSent.Load(), shim.fwdDropped.Load(), shim.backSent.Load(), shim.backDropped.Load())
	if shim.fwdDropped.Load() == 0 || shim.backDropped.Load() == 0 {
		t.Error("shim did not drop in both directions")
	}
}

// TestPreNegotiatedCaveat settles the pion caveat from the plan: with
// Negotiated:true DCEP is skipped, so each side only reports the reliability
// parameters it created the channel with, and a mismatch between the two ends
// is invisible. The in-band path (DCEP) is what the design relies on.
func TestPreNegotiatedCaveat(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	tunCh := make(chan *ServerSession, 1)
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.OnTun = func(s *ServerSession) {
			select {
			case tunCh <- s:
			default:
			}
		}
	})
	sess, err := dialClient(t, l, "alice", testToken, nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer sess.Close()
	var srv *ServerSession
	select {
	case srv = <-tunCh:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not report the tun channel")
	}

	// In-band tun channel: the receiver learned the sender's parameters over
	// DCEP, which is the only reason the server can report them at all.
	cliOrd, cliMax := sess.TunReliability()
	srvOrd, srvMax, ok := srv.TunReliability()
	if !ok {
		t.Fatal("server has no in-band tun channel")
	}
	t.Logf("in-band tun: client reports ordered=%v maxRetransmits=%v; server reports ordered=%v maxRetransmits=%v",
		cliOrd, fmtMax(cliMax), srvOrd, fmtMax(srvMax))
	if cliOrd || srvOrd || fmtMax(cliMax) != "0" || fmtMax(srvMax) != "0" {
		t.Fatalf("in-band tun parameters are not unreliable/unordered on both ends")
	}

	// Pre-negotiated channel, identical parameters on both sides.
	tr := true
	f := false
	var zero uint16
	idSame := uint16(7)
	cliDC, err := sess.PC().CreateDataChannel("pre-same", &pion.DataChannelInit{
		Negotiated: &tr, ID: &idSame, Ordered: &f, MaxRetransmits: &zero,
	})
	if err != nil {
		t.Fatalf("client pre-negotiated channel: %v", err)
	}
	srvDC, err := srv.PC().CreateDataChannel("pre-same", &pion.DataChannelInit{
		Negotiated: &tr, ID: &idSame, Ordered: &f, MaxRetransmits: &zero,
	})
	if err != nil {
		t.Fatalf("server pre-negotiated channel: %v", err)
	}
	waitOpen := func(name string, dc *pion.DataChannel) {
		ch := make(chan struct{}, 1)
		dc.OnOpen(func() {
			select {
			case ch <- struct{}{}:
			default:
			}
		})
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s pre-negotiated channel did not open", name)
		}
	}
	waitOpen("client", cliDC)
	waitOpen("server", srvDC)
	gotSame := make(chan string, 1)
	srvDC.OnMessage(func(m pion.DataChannelMessage) {
		select {
		case gotSame <- string(m.Data):
		default:
		}
	})
	if err := cliDC.SendText("same-params"); err != nil {
		t.Fatalf("pre-negotiated send: %v", err)
	}
	select {
	case v := <-gotSame:
		if v != "same-params" {
			t.Fatalf("pre-negotiated delivered %q", v)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("pre-negotiated channel did not deliver a message")
	}
	t.Logf("pre-negotiated same params: client reports ordered=%v maxRetransmits=%v; server reports ordered=%v maxRetransmits=%v",
		cliDC.Ordered(), fmtMax(cliDC.MaxRetransmits()), srvDC.Ordered(), fmtMax(srvDC.MaxRetransmits()))
	if cliDC.Ordered() || fmtMax(cliDC.MaxRetransmits()) != "0" || srvDC.Ordered() || fmtMax(srvDC.MaxRetransmits()) != "0" {
		t.Errorf("pre-negotiated channel with identical init should report the init on both sides")
	}

	// Pre-negotiated channel, mismatched parameters: the client creates it
	// unreliable/unordered, the server creates it with the pion defaults
	// (ordered, reliable). Nothing on the wire tells the server otherwise.
	idDiff := uint16(8)
	cliDiff, err := sess.PC().CreateDataChannel("pre-diff", &pion.DataChannelInit{
		Negotiated: &tr, ID: &idDiff, Ordered: &f, MaxRetransmits: &zero,
	})
	if err != nil {
		t.Fatalf("client pre-negotiated mismatched channel: %v", err)
	}
	srvDiff, err := srv.PC().CreateDataChannel("pre-diff", &pion.DataChannelInit{
		Negotiated: &tr, ID: &idDiff,
	})
	if err != nil {
		t.Fatalf("server pre-negotiated mismatched channel: %v", err)
	}
	waitOpen("client", cliDiff)
	waitOpen("server", srvDiff)
	gotDiff := make(chan string, 1)
	srvDiff.OnMessage(func(m pion.DataChannelMessage) {
		select {
		case gotDiff <- string(m.Data):
		default:
		}
	})
	sendErr := cliDiff.SendText("mismatch")
	var gotMismatch string
	if sendErr == nil {
		select {
		case gotMismatch = <-gotDiff:
		case <-time.After(3 * time.Second):
			gotMismatch = "<nothing>"
		}
	}
	t.Logf("pre-negotiated mismatched params: client reports ordered=%v maxRetransmits=%v; server reports ordered=%v maxRetransmits=%v; send err=%v; delivered=%q",
		cliDiff.Ordered(), fmtMax(cliDiff.MaxRetransmits()), srvDiff.Ordered(), fmtMax(srvDiff.MaxRetransmits()), sendErr, gotMismatch)
	if srvDiff.Ordered() != true || srvDiff.MaxRetransmits() != nil {
		t.Errorf("expected the server to report its own init (ordered=true, no maxRetransmits) and never learn the client's parameters")
	}
	if cliDiff.Ordered() != false || fmtMax(cliDiff.MaxRetransmits()) != "0" {
		t.Errorf("expected the client to report its own init (ordered=false, maxRetransmits=0)")
	}
}

func fmtMax(p *uint16) string {
	if p == nil {
		return "nil"
	}
	return strconv.Itoa(int(*p))
}

// TestAuthRejections checks every AUTH failure path end to end: the server
// must answer with auth_err, never call OnAuth, and drop the session.
func TestAuthRejections(t *testing.T) {
	key := CredentialKey(testToken)
	remac := func(r *AuthRequest) {
		r.MAC = hex.EncodeToString(AuthMAC(key, r.ClientID, r.SessionID, r.CliFP, r.SrvFP, r.TS))
	}
	cases := []struct {
		name   string
		mutate func(*AuthRequest)
		want   string
	}{
		{"bad mac", func(r *AuthRequest) { r.MAC = strings.Repeat("00", 32) }, "auth_failed"},
		{"claimed client fingerprint", func(r *AuthRequest) {
			r.CliFP = Fingerprint([]byte("not-the-client"))
			remac(r)
		}, "auth_failed"},
		{"claimed server fingerprint", func(r *AuthRequest) {
			r.SrvFP = Fingerprint([]byte("not-the-server"))
			remac(r)
		}, "auth_failed"},
		{"stale timestamp", func(r *AuthRequest) { r.TS -= 3600; remac(r) }, "auth_failed"},
		{"future timestamp", func(r *AuthRequest) { r.TS += 3600; remac(r) }, "auth_failed"},
		{"bad version", func(r *AuthRequest) { r.V = 1; remac(r) }, "auth_failed"},
		{"client id mismatch", func(r *AuthRequest) { r.ClientID = "bob"; remac(r) }, "client_mismatch"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reg := newRegistry(t, map[string]string{
				"alice": testToken,
				"bob":   "fedcba9876543210fedcba9876543210fedcba9876543210",
			})
			var auths atomic.Int32
			l := startListener(t, reg, func(c *ListenerConfig) {
				c.OnAuth = func(*ServerSession) { auths.Add(1) }
			})
			_, err := dialClient(t, l, "alice", testToken, func(d *DialConfig) {
				d.authMutate = tc.mutate
			})
			if err == nil {
				t.Fatal("dial succeeded with a tampered AUTH")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
			if auths.Load() != 0 {
				t.Fatal("OnAuth fired for a rejected AUTH")
			}
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if len(l.Sessions()) == 0 {
					return
				}
				time.Sleep(25 * time.Millisecond)
			}
			t.Fatalf("server kept %d session(s) after rejecting AUTH", len(l.Sessions()))
		})
	}

	// A ufrag that does not resolve: wrong key and revoked client. No
	// PeerConnection is created at all, so the client times out waiting for
	// ctrl to open and the listener counts the packet as unknown.
	t.Run("unknown ufrag", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			reg  func() *Registry
			key  []byte
		}{
			{"wrong key", func() *Registry { return newRegistry(t, map[string]string{"alice": testToken}) }, CredentialKey("another-token")},
			{"revoked", func() *Registry {
				r := newRegistry(t, map[string]string{"alice": testToken})
				r.Revoke("alice")
				return r
			}, key},
		} {
			t.Run(tc.name, func(t *testing.T) {
				reg := tc.reg()
				var auths atomic.Int32
				l := startListener(t, reg, func(c *ListenerConfig) {
					c.OnAuth = func(*ServerSession) { auths.Add(1) }
				})
				_, err := dialClient(t, l, "alice", testToken, func(d *DialConfig) {
					d.Key = tc.key
					d.AuthTimeout = 1500 * time.Millisecond
				})
				if err == nil {
					t.Fatal("dial succeeded with an unresolvable ufrag")
				}
				if !strings.Contains(err.Error(), "did not open in time") && !strings.Contains(err.Error(), "peer connection") {
					t.Fatalf("unexpected error: %v", err)
				}
				if auths.Load() != 0 || len(l.Sessions()) != 0 {
					t.Fatalf("unexpected server state: auths=%d sessions=%d", auths.Load(), len(l.Sessions()))
				}
				if l.UnknownUfrags() == 0 {
					t.Fatal("listener did not count the unknown ufrag")
				}
			})
		}
	})
}
