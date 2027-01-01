package desync

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"testing"
)

// recordOps is a socketOps that records what the sender does, without a
// network. stream is what the server eventually receives: the real bytes the
// kernel retransmits for a fake prefix, followed by every later write.
type recordOps struct {
	writes   [][]byte
	events   []string
	ttl      int // TTL in effect, 0 means the default
	ttlCalls int
	restores int

	fakeCalls       int
	fakeTTL         int
	fakeArg         []byte // fake bytes passed to sendFakePrefix
	fakeReal        []byte // real bytes passed to sendFakePrefix
	fakeTransmitted []byte // fake bytes that went out with the low TTL
	fakeQueued      int    // bytes sendFakePrefix reports as queued; -1 means all
	fakeErr         error
	setTTLErr       error
	restoreErr      error
	writeErr        error
	stream          []byte
}

func newRecordOps() *recordOps {
	return &recordOps{fakeQueued: -1}
}

func (o *recordOps) write(p []byte) (int, error) {
	if o.writeErr != nil {
		return 0, o.writeErr
	}
	o.writes = append(o.writes, append([]byte(nil), p...))
	o.events = append(o.events, fmt.Sprintf("write:%d:ttl=%d", len(p), o.ttl))
	o.stream = append(o.stream, p...)
	return len(p), nil
}

func (o *recordOps) setTTL(ttl int) error {
	o.ttlCalls++
	if o.setTTLErr != nil {
		o.events = append(o.events, fmt.Sprintf("setttl:%d:error", ttl))
		return o.setTTLErr
	}
	o.ttl = ttl
	o.events = append(o.events, fmt.Sprintf("setttl:%d", ttl))
	return nil
}

func (o *recordOps) restoreTTL() error {
	if o.restoreErr != nil {
		return o.restoreErr
	}
	o.restores++
	o.ttl = 0
	o.events = append(o.events, "restore")
	return nil
}

func (o *recordOps) sendFakePrefix(fake, real []byte) (int, error) {
	o.fakeCalls++
	o.fakeTTL = o.ttl
	o.fakeArg = append([]byte(nil), fake...)
	o.fakeReal = append([]byte(nil), real...)
	if o.fakeErr != nil {
		o.events = append(o.events, "fake:error")
		return 0, o.fakeErr
	}
	n := len(fake)
	if o.fakeQueued >= 0 {
		n = min(o.fakeQueued, n)
	}
	if n > 0 {
		o.fakeTransmitted = append(o.fakeTransmitted, fake[:n]...)
		// The kernel retransmits the restored bytes for those sequence numbers.
		o.stream = append(o.stream, real[:n]...)
	}
	o.events = append(o.events, fmt.Sprintf("fake:%d:ttl=%d", n, o.ttl))
	return n, nil
}

// writeEvents returns the events of the writes, in order.
func (o *recordOps) writeEvents() []string {
	var out []string
	for _, e := range o.events {
		if len(e) >= 6 && e[:6] == "write:" {
			out = append(out, e)
		}
	}
	return out
}

// wantWriteEvents builds the write events of segments sent with the TTL
// alternation sendSegments uses.
func wantWriteEvents(segments []Segment) []string {
	var out []string
	for _, s := range segments {
		if s.Lazy {
			out = append(out, fmt.Sprintf("write:%d:ttl=1", len(s.Packet)))
		} else {
			out = append(out, fmt.Sprintf("write:%d:ttl=0", len(s.Packet)))
		}
	}
	return out
}

// packets returns the segment packets as a byte slice list.
func packets(segments []Segment) [][]byte {
	out := make([][]byte, 0, len(segments))
	for _, s := range segments {
		out = append(out, s.Packet)
	}
	return out
}

// checkWrites verifies that the writes are exactly want, in order.
func checkWrites(t *testing.T, ops *recordOps, want [][]byte) {
	t.Helper()
	if len(ops.writes) != len(want) {
		t.Fatalf("got %d writes, want %d", len(ops.writes), len(want))
	}
	for i := range want {
		if !bytes.Equal(ops.writes[i], want[i]) {
			t.Errorf("write %d of %d bytes differs from the expected %d bytes", i, len(ops.writes[i]), len(want[i]))
		}
	}
}

// checkStream verifies that the bytes the server eventually receives are the
// original hello.
func checkStream(t *testing.T, ops *recordOps, hello []byte) {
	t.Helper()
	if !bytes.Equal(ops.stream, hello) {
		t.Errorf("server-visible stream of %d bytes differs from the %d-byte hello", len(ops.stream), len(hello))
	}
}

// lazyCount counts the lazy segments of segments.
func lazyCount(segments []Segment) int {
	n := 0
	for _, s := range segments {
		if s.Lazy {
			n++
		}
	}
	return n
}

// checkFakeHello verifies that b is a fake ClientHello record, or the prefix of
// one, built for wantSNI and wantSize bytes. A fresh fake hello differs from b
// in its random and key share, so only the stable parts are compared: the
// headers, and the SNI host name when the prefix reaches it.
func checkFakeHello(t *testing.T, b []byte, wantSNI string, wantSize int) {
	t.Helper()
	if len(b) < helloHeaderLen {
		t.Fatalf("fake ClientHello of %d bytes is shorter than a record and handshake header", len(b))
	}
	if b[0] != tlsRecordTypeHandshake || b[1] != 0x03 || b[5] != tlsHandshakeClientHello {
		t.Errorf("fake ClientHello starts with % x, want a TLS handshake record carrying a ClientHello", b[:helloHeaderLen])
	}
	if got := int(binary.BigEndian.Uint16(b[3:5])) + recordHeaderLen; got != wantSize {
		t.Errorf("fake ClientHello announces %d bytes, want %d", got, wantSize)
	}
	if got := int(b[6])<<16 | int(b[7])<<8 | int(b[8]); got != wantSize-helloHeaderLen {
		t.Errorf("fake ClientHello handshake length is %d, want %d", got, wantSize-helloHeaderLen)
	}
	if len(b) == wantSize {
		ch, err := ParseClientHello(b)
		if err != nil {
			t.Fatalf("fake ClientHello does not parse: %v", err)
		}
		if got := ch.SNI(); got != wantSNI {
			t.Errorf("fake ClientHello SNI = %q, want %q", got, wantSNI)
		}
		return
	}
	full, err := NewFakeClientHello(wantSNI, wantSize)
	if err != nil {
		t.Fatalf("NewFakeClientHello: %v", err)
	}
	start, end, ok := mustParse(t, full).SNIOffset()
	if !ok {
		t.Fatalf("fake ClientHello for %q has no SNI", wantSNI)
	}
	if end <= len(b) && string(b[start:end]) != wantSNI {
		t.Errorf("fake ClientHello prefix holds SNI %q at offset %d, want %q", b[start:end], start, wantSNI)
	}
}

func TestSendSplit(t *testing.T) {
	hello := mustHelloRaw(t, "example.com")
	cfg := planConfig(ModeSplit, "sni")
	ops := newRecordOps()
	if err := sendHello(ops, hello, cfg); err != nil {
		t.Fatalf("sendHello: %v", err)
	}
	segments, err := Plan(mustParse(t, hello), cfg)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if len(segments) < 3 {
		t.Fatalf("expected the hello to be split, got %d segments", len(segments))
	}
	checkWrites(t, ops, packets(segments))
	checkStream(t, ops, hello)
	if ops.ttlCalls != 0 || ops.restores != 0 {
		t.Errorf("split mode changed the TTL: %d setTTL calls, %d restores", ops.ttlCalls, ops.restores)
	}
	if ops.fakeCalls != 0 {
		t.Errorf("split mode called sendFakePrefix %d times", ops.fakeCalls)
	}
	if got, want := ops.writeEvents(), wantWriteEvents(segments); !slices.Equal(got, want) {
		t.Errorf("write events = %v, want %v", got, want)
	}
}

func TestSendDisorder(t *testing.T) {
	hello := mustHelloRaw(t, "example.com")
	cfg := planConfig(ModeDisorder, "sni")
	ops := newRecordOps()
	if err := sendHello(ops, hello, cfg); err != nil {
		t.Fatalf("sendHello: %v", err)
	}
	segments, err := Plan(mustParse(t, hello), cfg)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	lazy := lazyCount(segments)
	if lazy == 0 {
		t.Fatal("the disorder plan has no lazy segment")
	}
	checkWrites(t, ops, packets(segments))
	checkStream(t, ops, hello)
	if ops.ttlCalls != lazy {
		t.Errorf("setTTL called %d times, want %d (once per lazy segment)", ops.ttlCalls, lazy)
	}
	if ops.restores != lazy {
		t.Errorf("restoreTTL called %d times, want %d", ops.restores, lazy)
	}
	if ops.fakeCalls != 0 {
		t.Errorf("disorder mode called sendFakePrefix %d times", ops.fakeCalls)
	}

	// Each lazy segment is surrounded by TTL 1 and a restore, and the writes
	// happen with the TTL the plan asks for.
	var wantEvents []string
	for _, s := range segments {
		if s.Lazy {
			wantEvents = append(wantEvents, "setttl:1", fmt.Sprintf("write:%d:ttl=1", len(s.Packet)), "restore")
		} else {
			wantEvents = append(wantEvents, fmt.Sprintf("write:%d:ttl=0", len(s.Packet)))
		}
	}
	if !slices.Equal(ops.events, wantEvents) {
		t.Errorf("events = %v\nwant       %v", ops.events, wantEvents)
	}
}

func TestSendDisorderSplitNone(t *testing.T) {
	hello := mustHelloRaw(t, "example.com")
	ops := newRecordOps()
	if err := sendHello(ops, hello, planConfig(ModeDisorder, "none")); err != nil {
		t.Fatalf("sendHello: %v", err)
	}
	checkWrites(t, ops, [][]byte{hello})
	checkStream(t, ops, hello)
	if ops.ttlCalls != 0 || ops.restores != 0 {
		t.Errorf("disorder with split mode none changed the TTL: %d setTTL calls, %d restores", ops.ttlCalls, ops.restores)
	}
}

func TestSendOff(t *testing.T) {
	hello := mustHelloRaw(t, "example.com")
	ops := newRecordOps()
	if err := sendHello(ops, hello, planConfig(ModeOff, "sni")); err != nil {
		t.Fatalf("sendHello: %v", err)
	}
	checkWrites(t, ops, [][]byte{hello})
	checkStream(t, ops, hello)
	if ops.ttlCalls != 0 || ops.restores != 0 || ops.fakeCalls != 0 {
		t.Errorf("off mode touched the TTL or the fake path: %d setTTL, %d restore, %d fake", ops.ttlCalls, ops.restores, ops.fakeCalls)
	}
}

func TestSendFake(t *testing.T) {
	hello := mustHelloRaw(t, "example.com")
	cfg := planConfig(ModeFake, "sni")
	ops := newRecordOps()
	if err := sendHello(ops, hello, cfg); err != nil {
		t.Fatalf("sendHello: %v", err)
	}
	segments, err := Plan(mustParse(t, hello), cfg)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	first := segments[0].Packet

	if ops.fakeCalls != 1 {
		t.Fatalf("sendFakePrefix called %d times, want 1", ops.fakeCalls)
	}
	if ops.fakeTTL != int(cfg.TTL) {
		t.Errorf("sendFakePrefix ran with TTL %d, want %d", ops.fakeTTL, cfg.TTL)
	}
	if len(ops.fakeArg) != len(first) {
		t.Errorf("sendFakePrefix got %d fake bytes, want %d (the length of the first segment)", len(ops.fakeArg), len(first))
	}
	// The fake bytes are the start of a fake hello for the whole record, so
	// their record header announces len(hello) bytes.
	checkFakeHello(t, ops.fakeArg, cfg.FakeSNI, len(hello))
	if !bytes.Equal(ops.fakeReal, first) {
		t.Errorf("sendFakePrefix got %d real bytes that are not the first segment of %d bytes", len(ops.fakeReal), len(first))
	}
	if bytes.Equal(ops.fakeArg, first) {
		t.Error("the fake prefix equals the real prefix")
	}
	if !bytes.Equal(ops.fakeTransmitted, ops.fakeArg) {
		t.Error("the bytes sent with the low TTL are not the fake prefix")
	}
	// The real first segment is never written again: its sequence numbers are
	// filled by the fake send and its restore.
	checkWrites(t, ops, packets(segments[1:]))
	checkStream(t, ops, hello)

	lazy := lazyCount(segments[1:])
	if ops.ttlCalls != 1+lazy {
		t.Errorf("setTTL called %d times, want %d (one fake TTL plus %d lazy segments)", ops.ttlCalls, 1+lazy, lazy)
	}
	if ops.restores != 1+lazy {
		t.Errorf("restoreTTL called %d times, want %d", ops.restores, 1+lazy)
	}
	if got, want := ops.writeEvents(), wantWriteEvents(segments[1:]); !slices.Equal(got, want) {
		t.Errorf("write events = %v, want %v", got, want)
	}
	// The order is: fake TTL, fake send, restore, then the remaining segments.
	wantSetTTL := fmt.Sprintf("setttl:%d", cfg.TTL)
	wantFake := fmt.Sprintf("fake:%d:ttl=%d", len(first), cfg.TTL)
	if len(ops.events) < 3 || ops.events[0] != wantSetTTL || ops.events[1] != wantFake || ops.events[2] != "restore" {
		t.Errorf("events start with %v, want %s, %s, restore", ops.events[:min(3, len(ops.events))], wantSetTTL, wantFake)
	}
}

func TestSendFakeSplitNoneReplacesWholeHello(t *testing.T) {
	hello := mustHelloRaw(t, "example.com")
	cfg := planConfig(ModeFake, "none")
	ops := newRecordOps()
	if err := sendHello(ops, hello, cfg); err != nil {
		t.Fatalf("sendHello: %v", err)
	}
	if ops.fakeCalls != 1 {
		t.Fatalf("sendFakePrefix called %d times, want 1", ops.fakeCalls)
	}
	if len(ops.fakeArg) != len(hello) {
		t.Errorf("sendFakePrefix got %d fake bytes, want the whole %d-byte fake hello", len(ops.fakeArg), len(hello))
	}
	checkFakeHello(t, ops.fakeArg, cfg.FakeSNI, len(hello))
	if bytes.Equal(ops.fakeArg, hello) {
		t.Error("the fake hello equals the real hello")
	}
	if !bytes.Equal(ops.fakeReal, hello) {
		t.Error("sendFakePrefix did not get the whole real hello")
	}
	if len(ops.writes) != 0 {
		t.Errorf("got %d writes after the fake replaced the whole hello, want 0", len(ops.writes))
	}
	checkStream(t, ops, hello)
}

func TestSendFakeFailureFallsBack(t *testing.T) {
	hello := mustHelloRaw(t, "example.com")
	cfg := planConfig(ModeFake, "sni")
	ops := newRecordOps()
	ops.fakeErr = errors.New("fake path unavailable")
	if err := sendHello(ops, hello, cfg); err != nil {
		t.Fatalf("sendHello: %v", err)
	}
	if ops.fakeCalls != 1 {
		t.Errorf("sendFakePrefix called %d times, want 1", ops.fakeCalls)
	}
	// Nothing was queued, so the whole real hello is sent with disorder.
	fallback, err := Plan(mustParse(t, hello), planConfig(ModeDisorder, "sni"))
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	checkWrites(t, ops, packets(fallback))
	checkStream(t, ops, hello)
	// One TTL for the failed fake attempt, then one per lazy fallback segment.
	wantTTL := 1 + lazyCount(fallback)
	if ops.ttlCalls != wantTTL {
		t.Errorf("setTTL called %d times, want %d", ops.ttlCalls, wantTTL)
	}
	if ops.restores != wantTTL {
		t.Errorf("restoreTTL called %d times, want %d", ops.restores, wantTTL)
	}
	if ops.fakeTTL != int(cfg.TTL) {
		t.Errorf("fake TTL was %d, want %d", ops.fakeTTL, cfg.TTL)
	}
}

func TestSendFakeUnsupportedFallsBack(t *testing.T) {
	hello := mustHelloRaw(t, "example.com")
	ops := newRecordOps()
	ops.fakeErr = ErrFakeUnsupported
	if err := sendHello(ops, hello, planConfig(ModeFake, "sni")); err != nil {
		t.Fatalf("sendHello: %v", err)
	}
	checkStream(t, ops, hello)
	if ops.fakeCalls != 1 {
		t.Errorf("sendFakePrefix called %d times, want 1", ops.fakeCalls)
	}
	fallback, err := Plan(mustParse(t, hello), planConfig(ModeDisorder, "sni"))
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	checkWrites(t, ops, packets(fallback))
}

func TestSendFakeInvalidSNIFallsBack(t *testing.T) {
	hello := mustHelloRaw(t, "example.com")
	ops := newRecordOps()
	// An IP-literal fake SNI cannot be built: nothing is sent with the fake
	// path and the real hello goes out with disorder.
	cfg := Config{Mode: ModeFake, SplitMode: "sni", FakeSNI: "1.1.1.1", TTL: 8}
	if err := sendHello(ops, hello, cfg); err != nil {
		t.Fatalf("sendHello: %v", err)
	}
	if ops.fakeCalls != 0 {
		t.Errorf("sendFakePrefix called %d times, want 0", ops.fakeCalls)
	}
	checkStream(t, ops, hello)
	fallback, err := Plan(mustParse(t, hello), planConfig(ModeDisorder, "sni"))
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	checkWrites(t, ops, packets(fallback))
}

func TestSendFakePartial(t *testing.T) {
	hello := mustHelloRaw(t, "example.com")
	cfg := planConfig(ModeFake, "sni")
	segments, err := Plan(mustParse(t, hello), cfg)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	first := segments[0].Packet
	n := len(first) / 2
	if n < 1 {
		t.Fatalf("first segment of %d bytes is too short for a partial send", len(first))
	}

	ops := newRecordOps()
	ops.fakeQueued = n
	if err := sendHello(ops, hello, cfg); err != nil {
		t.Fatalf("sendHello: %v", err)
	}
	if ops.fakeCalls != 1 {
		t.Fatalf("sendFakePrefix called %d times, want 1", ops.fakeCalls)
	}
	// The first n bytes are restored through the fake path; the rest of the
	// first segment is written normally, then the remaining segments.
	wantWrites := append([][]byte{first[n:]}, packets(segments[1:])...)
	checkWrites(t, ops, wantWrites)
	checkStream(t, ops, hello)
	if len(ops.fakeTransmitted) != n {
		t.Errorf("fake bytes transmitted = %d, want %d", len(ops.fakeTransmitted), n)
	}
	lazy := lazyCount(segments[1:])
	if ops.ttlCalls != 1+lazy || ops.restores != 1+lazy {
		t.Errorf("setTTL/restore calls = %d/%d, want %d/%d", ops.ttlCalls, ops.restores, 1+lazy, 1+lazy)
	}
}

func TestSendAuto(t *testing.T) {
	hello := mustHelloRaw(t, "example.com")

	t.Run("uses the fake path when it works", func(t *testing.T) {
		cfg := planConfig(ModeAuto, "sni")
		ops := newRecordOps()
		if err := sendHello(ops, hello, cfg); err != nil {
			t.Fatalf("sendHello: %v", err)
		}
		if ops.fakeCalls != 1 {
			t.Errorf("sendFakePrefix called %d times, want 1", ops.fakeCalls)
		}
		segments, err := Plan(mustParse(t, hello), cfg)
		if err != nil {
			t.Fatalf("Plan: %v", err)
		}
		checkWrites(t, ops, packets(segments[1:]))
		checkStream(t, ops, hello)
		if ops.fakeTTL != int(cfg.TTL) {
			t.Errorf("fake TTL was %d, want %d", ops.fakeTTL, cfg.TTL)
		}
	})

	t.Run("falls back to disorder when the fake path fails", func(t *testing.T) {
		cfg := planConfig(ModeAuto, "sni")
		ops := newRecordOps()
		ops.fakeErr = errors.New("fake path failed")
		if err := sendHello(ops, hello, cfg); err != nil {
			t.Fatalf("sendHello: %v", err)
		}
		if ops.fakeCalls != 1 {
			t.Errorf("sendFakePrefix called %d times, want 1", ops.fakeCalls)
		}
		fallback, err := Plan(mustParse(t, hello), planConfig(ModeDisorder, "sni"))
		if err != nil {
			t.Fatalf("Plan: %v", err)
		}
		checkWrites(t, ops, packets(fallback))
		checkStream(t, ops, hello)
		wantTTL := 1 + lazyCount(fallback)
		if ops.ttlCalls != wantTTL || ops.restores != wantTTL {
			t.Errorf("setTTL/restoreTTL called %d/%d times, want %d/%d", ops.ttlCalls, ops.restores, wantTTL, wantTTL)
		}
	})

	t.Run("falls back when the fake path is unsupported", func(t *testing.T) {
		ops := newRecordOps()
		ops.fakeErr = ErrFakeUnsupported
		if err := sendHello(ops, hello, planConfig(ModeAuto, "sni")); err != nil {
			t.Fatalf("sendHello: %v", err)
		}
		checkStream(t, ops, hello)
		fallback, err := Plan(mustParse(t, hello), planConfig(ModeDisorder, "sni"))
		if err != nil {
			t.Fatalf("Plan: %v", err)
		}
		checkWrites(t, ops, packets(fallback))
	})
}

func TestSendTTLUnsupported(t *testing.T) {
	hello := mustHelloRaw(t, "example.com")
	cfg := planConfig(ModeDisorder, "sni")
	segments, err := Plan(mustParse(t, hello), cfg)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	ops := newRecordOps()
	ops.setTTLErr = ErrTTLUnsupported
	if err := sendHello(ops, hello, cfg); err != nil {
		t.Fatalf("sendHello: %v", err)
	}
	// The first lazy segment tries the TTL, then the trick is dropped and the
	// segments are written normally.
	checkWrites(t, ops, packets(segments))
	checkStream(t, ops, hello)
	if ops.ttlCalls != 1 {
		t.Errorf("setTTL called %d times, want 1 (then disabled)", ops.ttlCalls)
	}
	if ops.restores != 0 {
		t.Errorf("restoreTTL called %d times, want 0", ops.restores)
	}
}

func TestSendNoSNI(t *testing.T) {
	hello := mustHelloRaw(t, "1.1.1.1") // no SNI
	if ch := mustParse(t, hello); ch.SNI() != "" {
		t.Fatalf("test hello has SNI %q, want none", ch.SNI())
	}

	t.Run("split falls back to the whole hello", func(t *testing.T) {
		ops := newRecordOps()
		if err := sendHello(ops, hello, planConfig(ModeSplit, "sni")); err != nil {
			t.Fatalf("sendHello: %v", err)
		}
		checkWrites(t, ops, [][]byte{hello})
		checkStream(t, ops, hello)
		if ops.ttlCalls != 0 || ops.fakeCalls != 0 {
			t.Errorf("unexpected TTL or fake use: %d setTTL, %d fake", ops.ttlCalls, ops.fakeCalls)
		}
	})

	t.Run("disorder falls back to the whole hello", func(t *testing.T) {
		ops := newRecordOps()
		if err := sendHello(ops, hello, planConfig(ModeDisorder, "sni")); err != nil {
			t.Fatalf("sendHello: %v", err)
		}
		checkWrites(t, ops, [][]byte{hello})
		checkStream(t, ops, hello)
		if ops.ttlCalls != 0 {
			t.Errorf("setTTL called %d times, want 0", ops.ttlCalls)
		}
	})

	t.Run("fake replaces the whole hello", func(t *testing.T) {
		cfg := planConfig(ModeFake, "sni")
		ops := newRecordOps()
		if err := sendHello(ops, hello, cfg); err != nil {
			t.Fatalf("sendHello: %v", err)
		}
		if len(ops.fakeArg) != len(hello) {
			t.Errorf("sendFakePrefix got %d fake bytes, want the whole %d-byte fake hello", len(ops.fakeArg), len(hello))
		}
		checkFakeHello(t, ops.fakeArg, cfg.FakeSNI, len(hello))
		if !bytes.Equal(ops.fakeReal, hello) {
			t.Error("the fake send did not replace the whole hello")
		}
		if len(ops.writes) != 0 {
			t.Errorf("got %d writes, want 0", len(ops.writes))
		}
		checkStream(t, ops, hello)
	})
}

func TestSendUnknownSplitModeFallsBack(t *testing.T) {
	hello := mustHelloRaw(t, "example.com")
	for _, mode := range []Mode{ModeSplit, ModeDisorder} {
		ops := newRecordOps()
		if err := sendHello(ops, hello, planConfig(mode, "bogus")); err != nil {
			t.Fatalf("sendHello(%s): %v", mode, err)
		}
		checkWrites(t, ops, [][]byte{hello})
		checkStream(t, ops, hello)
		if ops.ttlCalls != 0 {
			t.Errorf("sendHello(%s): setTTL called %d times, want 0", mode, ops.ttlCalls)
		}
	}
}

func TestSendNotAClientHello(t *testing.T) {
	ops := newRecordOps()
	msg := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if err := sendHello(ops, msg, planConfig(ModeDisorder, "sni")); err != nil {
		t.Fatalf("sendHello: %v", err)
	}
	checkWrites(t, ops, [][]byte{msg})
	checkStream(t, ops, msg)
	if ops.ttlCalls != 0 || ops.fakeCalls != 0 {
		t.Errorf("unexpected TTL or fake use: %d setTTL, %d fake", ops.ttlCalls, ops.fakeCalls)
	}
}

func TestSendWriteError(t *testing.T) {
	hello := mustHelloRaw(t, "example.com")
	ops := newRecordOps()
	ops.writeErr = errors.New("connection reset")
	if err := sendHello(ops, hello, planConfig(ModeSplit, "sni")); err == nil {
		t.Fatal("sendHello succeeded despite a write error")
	}
}

func TestSendFakeRestoreErrorAfterCommit(t *testing.T) {
	hello := mustHelloRaw(t, "example.com")
	cfg := planConfig(ModeFake, "sni")
	ops := newRecordOps()
	ops.restoreErr = errors.New("socket gone")
	if err := sendHello(ops, hello, cfg); err == nil {
		t.Fatal("sendHello succeeded despite a failed TTL restore")
	}
	// Committed: the hello is not sent again from the start, so what the
	// server would see is a prefix of the original hello, not a duplicate.
	if ops.fakeCalls != 1 {
		t.Errorf("sendFakePrefix called %d times, want 1", ops.fakeCalls)
	}
	if len(ops.stream) == 0 || len(ops.stream) > len(hello) || !bytes.Equal(ops.stream, hello[:len(ops.stream)]) {
		t.Errorf("server-visible stream of %d bytes is not a prefix of the %d-byte hello", len(ops.stream), len(hello))
	}
}
