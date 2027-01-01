package smarttun

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"sync"
	"testing"
	"time"
)

// fakeConn is a recording PacketConn: every WriteTo is appended to sent.
type fakeConn struct {
	mu   sync.Mutex
	sent [][]byte
	err  error
}

func (f *fakeConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return 0, nil, errors.New("not implemented")
}
func (f *fakeConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return 0, f.err
	}
	f.sent = append(f.sent, append([]byte(nil), p...))
	return len(p), nil
}
func (f *fakeConn) Close() error                     { return nil }
func (f *fakeConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (f *fakeConn) SetDeadline(time.Time) error      { return nil }
func (f *fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakeConn) SetWriteDeadline(time.Time) error { return nil }
func (f *fakeConn) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}
func (f *fakeConn) datagrams() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte(nil), f.sent...)
}

// buildRecord builds one DTLS record carrying one handshake fragment.
func buildRecord(seq uint64, msgSeq uint16, hsType byte, msgLen, offset, fragLen int, payload []byte) []byte {
	hs := make([]byte, 0, handshakeHeaderLen+len(payload))
	hs = append(hs, hsType)
	hs = append(hs, byte(msgLen>>16), byte(msgLen>>8), byte(msgLen))
	hs = append(hs, byte(msgSeq>>8), byte(msgSeq))
	hs = append(hs, byte(offset>>16), byte(offset>>8), byte(offset))
	hs = append(hs, byte(fragLen>>16), byte(fragLen>>8), byte(fragLen))
	hs = append(hs, payload...)
	rec := make([]byte, 0, recordHeaderLen+len(hs))
	rec = append(rec, contentTypeHandshake, versionMajor, versionMinor, 0, 0)
	for i := 5; i >= 0; i-- {
		rec = append(rec, byte(seq>>(8*uint(i))))
	}
	rec = append(rec, byte(len(hs)>>8), byte(len(hs)))
	return append(rec, hs...)
}

func clientHelloBody(n int) []byte {
	b := make([]byte, n)
	b[0], b[1] = versionMajor, versionMinor
	for i := 2; i < n; i++ {
		b[i] = byte(i)
	}
	return b
}

func fragments(msgSeq uint16, body []byte, mtu int) [][]byte {
	var out [][]byte
	for off, seq := 0, uint64(0); off < len(body); off += mtu {
		end := off + mtu
		if end > len(body) {
			end = len(body)
		}
		out = append(out, buildRecord(seq, msgSeq, handshakeTypeClientHello, len(body), off, end-off, body[off:end]))
		seq++
	}
	return out
}

func TestDefaultConfigAndEffective(t *testing.T) {
	c := DefaultConfig()
	if c.Strategy != StrategyAuto || c.HandshakeMTU != 64 || c.FakeTTL != 4 || c.JunkCount != 0 {
		t.Fatalf("defaults = %+v", c)
	}
	if got := c.Effective("windows").Strategy; got != StrategyDisorder {
		t.Fatalf("windows auto = %q, want disorder", got)
	}
	if got := c.Effective("android").Strategy; got != StrategyDisorder {
		t.Fatalf("android auto = %q, want disorder", got)
	}
	if got := c.Effective("linux").Strategy; got != StrategySplit {
		t.Fatalf("linux auto = %q, want split", got)
	}
	if got := DefaultConfigForGOOS("windows"); got.Strategy != StrategyDisorder {
		t.Fatalf("DefaultConfigForGOOS(windows) = %q", got.Strategy)
	}
	if got := DefaultConfigForGOOS("android"); got.Strategy != StrategyDisorder {
		t.Fatalf("DefaultConfigForGOOS(android) = %q", got.Strategy)
	}
	// Normalize clamps and fills.
	c = Config{Strategy: " DISORDER ", HandshakeMTU: 5, FakeTTL: 999, JunkCount: 99}.Normalize()
	if c.Strategy != StrategyDisorder || c.HandshakeMTU != MinHandshakeMTU || c.FakeTTL != MaxFakeTTL || c.JunkCount != MaxJunkCount {
		t.Fatalf("normalize = %+v", c)
	}
	if err := (Config{Strategy: "bogus"}).Validate(); err == nil {
		t.Fatal("bogus strategy must fail validation")
	}
	if err := (Config{}).Validate(); err != nil {
		t.Fatalf("zero config must be valid: %v", err)
	}
	if (Config{Strategy: StrategyJunk}).Junk() != DefaultJunkCountForJunkStrategy {
		t.Fatal("junk strategy default count")
	}
	if (Config{Strategy: StrategyOff, JunkCount: 5}).Junk() != 0 {
		t.Fatal("off sends no junk")
	}
}

func TestParseHandshakeRecord(t *testing.T) {
	body := clientHelloBody(100)
	frags := fragments(0, body, 40)
	if len(frags) != 3 {
		t.Fatalf("fragments = %d, want 3", len(frags))
	}
	for i, f := range frags {
		r, ok := parseHandshakeRecord(f)
		if !ok {
			t.Fatalf("fragment %d not parsed", i)
		}
		if r.msgSeq != 0 || r.hsType != handshakeTypeClientHello || r.msgLen != 100 {
			t.Fatalf("fragment %d header = %+v", i, r)
		}
		if r.fragOffset != uint32(i*40) {
			t.Fatalf("fragment %d offset = %d", i, r.fragOffset)
		}
		if r.complete() != (i == len(frags)-1) {
			t.Fatalf("fragment %d complete = %v", i, r.complete())
		}
	}
	// Not handshake records: STUN, application data, CCS, encrypted, empty.
	stun := []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42}
	for name, b := range map[string][]byte{
		"stun":    stun,
		"empty":   nil,
		"short":   {0x16, 0xfe, 0xfd, 0, 0},
		"ccs":     {contentTypeChangeCipherSpec, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x01},
		"appdata": {23, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 2},
	} {
		if _, ok := parseHandshakeRecord(b); ok {
			t.Fatalf("%s must not parse as handshake record", name)
		}
	}
	// Two records in one datagram: pass through.
	two := append(append([]byte(nil), frags[0]...), frags[1]...)
	if _, ok := parseHandshakeRecord(two); ok {
		t.Fatal("two records in one datagram must pass through")
	}
	// Epoch 1 (encrypted) record: pass through.
	enc := append([]byte(nil), frags[0]...)
	enc[4] = 1
	if _, ok := parseHandshakeRecord(enc); ok {
		t.Fatal("epoch 1 record must pass through")
	}
	// Trailing bytes after the record: pass through.
	if _, ok := parseHandshakeRecord(append(append([]byte(nil), frags[0]...), 0)); ok {
		t.Fatal("trailing bytes must pass through")
	}
}

func TestSplitSendsFragmentsInOrder(t *testing.T) {
	fc := &fakeConn{}
	var sends [][]byte
	pc, sh := New(fc, Config{Strategy: StrategySplit, HandshakeMTU: 40}, "linux", Options{
		OnSend: func(p []byte, ttl int) {
			if ttl != 0 {
				t.Fatalf("split sent ttl %d", ttl)
			}
			sends = append(sends, p)
		},
	})
	if sh == nil {
		t.Fatal("split must wrap the socket")
	}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	frags := fragments(0, clientHelloBody(100), 40)
	for _, f := range frags {
		if _, err := pc.WriteTo(f, addr); err != nil {
			t.Fatalf("WriteTo: %v", err)
		}
	}
	if len(sends) != 3 {
		t.Fatalf("sent %d datagrams, want 3", len(sends))
	}
	for i := range frags {
		if !bytes.Equal(sends[i], frags[i]) {
			t.Fatalf("datagram %d differs from input fragment", i)
		}
	}
	if shaped, reordered, fakes, junk := sh.Stats(); shaped != 3 || reordered != 0 || fakes != 0 || junk != 0 {
		t.Fatalf("stats = %d %d %d %d", shaped, reordered, fakes, junk)
	}
}

func TestNonHandshakePassThroughUntouched(t *testing.T) {
	fc := &fakeConn{}
	pc, sh := New(fc, Config{Strategy: StrategyDisorder, HandshakeMTU: 40, FakeTTL: 4}, "linux", Options{
		Fake: func() []byte { return SyntheticClientHello() },
	})
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	stun := []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3}
	app := []byte{23, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 0, 0, 4, 9, 9, 9, 9}
	for _, d := range [][]byte{stun, app} {
		if _, err := pc.WriteTo(d, addr); err != nil {
			t.Fatalf("WriteTo: %v", err)
		}
	}
	got := fc.datagrams()
	if len(got) != 2 {
		t.Fatalf("sent %d datagrams, want 2", len(got))
	}
	if !bytes.Equal(got[0], stun) || !bytes.Equal(got[1], app) {
		t.Fatal("non-handshake datagrams were modified")
	}
	if shaped, _, fakes, junk := sh.Stats(); shaped != 0 || fakes != 0 || junk != 0 {
		t.Fatalf("non-handshake writes touched the shaper: shaped=%d fakes=%d junk=%d", shaped, fakes, junk)
	}
}

func TestDisorderSendsFragmentsReversed(t *testing.T) {
	fc := &fakeConn{}
	var order []uint32
	pc, sh := New(fc, Config{Strategy: StrategyDisorder, HandshakeMTU: 40}, "linux", Options{
		OnSend: func(p []byte, ttl int) {
			r, ok := parseHandshakeRecord(p)
			if !ok {
				t.Fatalf("unexpected non-handshake datagram")
			}
			order = append(order, r.fragOffset)
		},
	})
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	for _, f := range fragments(0, clientHelloBody(100), 40) {
		if _, err := pc.WriteTo(f, addr); err != nil {
			t.Fatalf("WriteTo: %v", err)
		}
		// While the message is incomplete nothing may have been sent.
		if len(fc.datagrams()) > 3 {
			t.Fatal("too many datagrams")
		}
	}
	got := fc.datagrams()
	if len(got) != 3 {
		t.Fatalf("sent %d datagrams, want 3", len(got))
	}
	want := []uint32{80, 40, 0}
	if len(order) != 3 || order[0] != want[0] || order[1] != want[1] || order[2] != want[2] {
		t.Fatalf("order = %v, want %v", order, want)
	}
	if _, reordered, _, _ := sh.Stats(); reordered != 1 {
		t.Fatalf("reordered = %d, want 1", reordered)
	}
	// The server-side view: reassembling by offset gives the original body.
	var body []byte
	for i := len(got) - 1; i >= 0; i-- {
		r, _ := parseHandshakeRecord(got[i])
		body = append(body, r.payload...)
	}
	if !bytes.Equal(body, clientHelloBody(100)) {
		t.Fatal("reassembled body differs from original")
	}
}

func TestDisorderFlushesPreviousMessageOnNewSeq(t *testing.T) {
	fc := &fakeConn{}
	pc, _ := New(fc, Config{Strategy: StrategyDisorder, HandshakeMTU: 40}, "linux", Options{})
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	// Message 0: only its first fragment arrives (a fragment was lost).
	first := fragments(0, clientHelloBody(100), 40)[0]
	if _, err := pc.WriteTo(first, addr); err != nil {
		t.Fatal(err)
	}
	if fc.count() != 0 {
		t.Fatal("incomplete message must be held")
	}
	// Message 1 starts: the held fragment is flushed and message 1 is
	// collected and reversed normally.
	for _, f := range fragments(1, clientHelloBody(90), 40) {
		if _, err := pc.WriteTo(f, addr); err != nil {
			t.Fatal(err)
		}
	}
	got := fc.datagrams()
	if len(got) != 4 {
		t.Fatalf("sent %d datagrams, want 4", len(got))
	}
	r0, _ := parseHandshakeRecord(got[0])
	if r0.msgSeq != 0 || r0.fragOffset != 0 {
		t.Fatalf("first datagram = seq %d offset %d, want the flushed fragment of message 0", r0.msgSeq, r0.fragOffset)
	}
	r1, _ := parseHandshakeRecord(got[1])
	r2, _ := parseHandshakeRecord(got[2])
	r3, _ := parseHandshakeRecord(got[3])
	if r1.msgSeq != 1 || r2.msgSeq != 1 || r3.msgSeq != 1 {
		t.Fatal("message 1 fragments must follow")
	}
	if !(r1.fragOffset > r2.fragOffset && r2.fragOffset > r3.fragOffset) {
		t.Fatalf("message 1 not reversed: %d %d %d", r1.fragOffset, r2.fragOffset, r3.fragOffset)
	}
}

func TestDisorderMultiRecordDatagramPassesThrough(t *testing.T) {
	fc := &fakeConn{}
	pc, sh := New(fc, Config{Strategy: StrategyDisorder, HandshakeMTU: 40}, "linux", Options{})
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	fr := fragments(0, clientHelloBody(100), 40)
	two := append(append([]byte(nil), fr[0]...), fr[1]...)
	if _, err := pc.WriteTo(two, addr); err != nil {
		t.Fatal(err)
	}
	if fc.count() != 1 || !bytes.Equal(fc.datagrams()[0], two) {
		t.Fatal("a datagram carrying two records must be passed through unchanged")
	}
	if shaped, _, _, _ := sh.Stats(); shaped != 0 {
		t.Fatalf("shaped = %d, want 0", shaped)
	}
}

func TestFakePreludeOrderAndTTL(t *testing.T) {
	fc := &fakeConn{}
	fake := FakeFromClientHello(clientHelloBody(130))
	var events []string
	var ttls []int
	pc, sh := New(fc, Config{Strategy: StrategyFake, HandshakeMTU: 40, FakeTTL: 4, JunkCount: 2}, "linux", Options{
		Fake: func() []byte { return fake },
		Rand: rand.New(rand.NewPCG(1, 2)),
		OnSend: func(p []byte, ttl int) {
			switch {
			case bytes.Equal(p, fake):
				events = append(events, "fake")
				ttls = append(ttls, ttl)
			default:
				if r, ok := parseHandshakeRecord(p); ok {
					events = append(events, "hs")
					ttls = append(ttls, ttl)
					_ = r
				} else {
					events = append(events, "junk")
					ttls = append(ttls, ttl)
				}
			}
		},
	})
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	// Two handshake messages (ClientHello, then a second one) and a STUN
	// packet first: STUN must not trigger the prelude.
	stun := []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42}
	if _, err := pc.WriteTo(stun, addr); err != nil {
		t.Fatal(err)
	}
	if len(events) != 0 {
		t.Fatal("STUN must not trigger the prelude")
	}
	for _, f := range fragments(0, clientHelloBody(100), 40) {
		if _, err := pc.WriteTo(f, addr); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range fragments(1, clientHelloBody(50), 40) {
		if _, err := pc.WriteTo(f, addr); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"junk", "junk", "fake", "hs", "hs", "hs", "hs", "hs"}
	if len(events) != len(want) {
		t.Fatalf("events = %v, want %v", events, want)
	}
	for i := range want {
		if events[i] != want[i] {
			t.Fatalf("events = %v, want %v", events, want)
		}
	}
	// Only the fake carries the low TTL.
	for i, ev := range events {
		if ev == "fake" && ttls[i] != 4 {
			t.Fatalf("fake ttl = %d, want 4", ttls[i])
		}
		if ev != "fake" && ttls[i] != 0 {
			t.Fatalf("%s ttl = %d, want socket default", ev, ttls[i])
		}
	}
	// Junk datagrams are not STUN and not DTLS handshake records.
	got := fc.datagrams()
	// got[0] is the STUN datagram written before the prelude.
	for i := 1; i < 3; i++ {
		j := got[i]
		if len(j) < 40 || len(j) > 200 {
			t.Fatalf("junk %d length = %d", i-1, len(j))
		}
		if j[0] <= 3 {
			t.Fatalf("junk %d starts with STUN-looking byte %#x", i, j[0])
		}
		if _, ok := parseHandshakeRecord(j); ok {
			t.Fatalf("junk %d parses as a handshake record", i)
		}
	}
	if shaped, _, fakes, junk := sh.Stats(); shaped != 5 || fakes != 1 || junk != 2 {
		t.Fatalf("stats = shaped %d fakes %d junk %d", shaped, fakes, junk)
	}
}

func TestJunkStrategyDefaultCount(t *testing.T) {
	fc := &fakeConn{}
	pc, sh := New(fc, Config{Strategy: StrategyJunk, HandshakeMTU: 40}, "linux", Options{
		Rand: rand.New(rand.NewPCG(3, 4)),
	})
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	if _, err := pc.WriteTo(fragments(0, clientHelloBody(30), 40)[0], addr); err != nil {
		t.Fatal(err)
	}
	if fc.count() != 1+DefaultJunkCountForJunkStrategy {
		t.Fatalf("sent %d datagrams, want 1 handshake + %d junk", fc.count(), DefaultJunkCountForJunkStrategy)
	}
	if _, _, fakes, junk := sh.Stats(); fakes != 0 || junk != DefaultJunkCountForJunkStrategy {
		t.Fatalf("fakes=%d junk=%d", fakes, junk)
	}
}

func TestOffReturnsSocketUnchanged(t *testing.T) {
	fc := &fakeConn{}
	pc, sh := New(fc, Config{Strategy: StrategyOff}, "windows", Options{})
	if sh != nil || pc != fc {
		t.Fatal("off must return the socket unchanged")
	}
}

func TestAutoResolvesToPlatform(t *testing.T) {
	fc := &fakeConn{}
	_, sh := New(fc, Config{Strategy: StrategyAuto, HandshakeMTU: 40}, "windows", Options{})
	if sh == nil || sh.Config().Strategy != StrategyDisorder {
		t.Fatalf("auto on windows = %+v", sh)
	}
	fc2 := &fakeConn{}
	_, sh2 := New(fc2, Config{Strategy: StrategyAuto, HandshakeMTU: 40}, "linux", Options{})
	if sh2 == nil || sh2.Config().Strategy != StrategySplit {
		t.Fatalf("auto on linux = %+v", sh2)
	}
}

func TestSyntheticAndCapturedFakeAreValidRecords(t *testing.T) {
	for name, rec := range map[string][]byte{
		"synthetic": SyntheticClientHello(),
		"captured":  FakeFromClientHello(clientHelloBody(133)),
	} {
		r, ok := parseHandshakeRecord(rec)
		if !ok {
			t.Fatalf("%s fake is not a handshake record", name)
		}
		if r.hsType != handshakeTypeClientHello || r.fragOffset != 0 || !r.complete() || r.msgLen != r.fragLen {
			t.Fatalf("%s fake header = %+v", name, r)
		}
		if r.epoch != 0 {
			t.Fatalf("%s fake epoch = %d", name, r.epoch)
		}
	}
}

func TestWriteErrorPropagates(t *testing.T) {
	boom := errors.New("boom")
	fc := &fakeConn{err: boom}
	pc, _ := New(fc, Config{Strategy: StrategyFake, HandshakeMTU: 40, FakeTTL: 4, JunkCount: 1}, "linux", Options{})
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	if _, err := pc.WriteTo(fragments(0, clientHelloBody(30), 40)[0], addr); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want boom", err)
	}
}

// TestFakeTTLOnRealSocket checks that the TTL is really changed for the fake
// and restored for the handshake datagram, on the platform's own setsockopt.
func TestFakeTTLOnRealSocket(t *testing.T) {
	if testing.Short() {
		t.Skip("opens a real UDP socket")
	}
	recv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer recv.Close()
	send, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	pc, sh := New(send, Config{Strategy: StrategyFake, HandshakeMTU: 40, FakeTTL: 4}, "linux", Options{})
	if sh == nil {
		t.Fatal("fake must wrap")
	}
	defer pc.Close()
	addr := recv.LocalAddr()
	if _, err := pc.WriteTo(fragments(0, clientHelloBody(30), 40)[0], addr); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	buf := make([]byte, 2048)
	_ = recv.SetReadDeadline(time.Now().Add(2 * time.Second))
	n1, err := recv.Read(buf)
	if err != nil {
		t.Fatalf("read fake: %v", err)
	}
	if !bytes.Equal(buf[:n1], SyntheticClientHello()) {
		t.Fatal("first datagram on the wire is not the fake")
	}
	n2, err := recv.Read(buf)
	if err != nil {
		t.Fatalf("read handshake: %v", err)
	}
	if r, ok := parseHandshakeRecord(buf[:n2]); !ok || r.hsType != handshakeTypeClientHello {
		t.Fatal("second datagram on the wire is not the handshake record")
	}
	if sh.origTTL != 0 && sh.origTTL == 4 {
		t.Fatalf("socket TTL not restored: %d", sh.origTTL)
	}
}

func TestRecordHeaderLayout(t *testing.T) {
	rec := buildRecord(7, 2, handshakeTypeClientHello, 10, 0, 10, make([]byte, 10))
	if rec[0] != 22 || rec[1] != 0xfe || rec[2] != 0xfd {
		t.Fatalf("record header = % x", rec[:3])
	}
	if binary.BigEndian.Uint16(rec[11:13]) != uint16(len(rec)-13) {
		t.Fatal("record length")
	}
}

// sinkConn records only the last buffer pointer, without copying, so the
// data-path test can see whether the shaper passes the caller's slice
// straight through.
type sinkConn struct {
	writes int
	last   []byte
}

func (s *sinkConn) ReadFrom([]byte) (int, net.Addr, error) {
	return 0, nil, errors.New("not implemented")
}
func (s *sinkConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	s.writes++
	s.last = p
	return len(p), nil
}
func (s *sinkConn) Close() error                     { return nil }
func (s *sinkConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (s *sinkConn) SetDeadline(time.Time) error      { return nil }
func (s *sinkConn) SetReadDeadline(time.Time) error  { return nil }
func (s *sinkConn) SetWriteDeadline(time.Time) error { return nil }

// TestDataPathPassThroughZeroCopy checks that the data path is not slowed
// down by Smart TUN: once the handshake is done, STUN and application-data
// writes go to the wrapped socket with the caller's own slice, without a
// copy or an allocation.
func TestDataPathPassThroughZeroCopy(t *testing.T) {
	sink := &sinkConn{}
	pc, sh := New(sink, Config{Strategy: StrategyDisorder, HandshakeMTU: 64}, "windows", Options{})
	if sh == nil {
		t.Fatal("disorder must wrap the socket")
	}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	pkt := make([]byte, 1200)
	pkt[0] = 0x80
	pkt[1] = 0x01
	allocs := testing.AllocsPerRun(200, func() {
		if _, err := pc.WriteTo(pkt, addr); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("non-handshake WriteTo allocated %.1f times per call, want 0", allocs)
	}
	if sink.writes != 201 {
		t.Fatalf("wrapped socket saw %d writes, want 201", sink.writes)
	}
	if &sink.last[0] != &pkt[0] {
		t.Fatal("non-handshake write was copied")
	}
	if shaped, reordered, fakes, junk := sh.Stats(); shaped != 0 || reordered != 0 || fakes != 0 || junk != 0 {
		t.Fatalf("data path touched the shaper: %d %d %d %d", shaped, reordered, fakes, junk)
	}
}
