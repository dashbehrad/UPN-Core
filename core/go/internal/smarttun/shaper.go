package smarttun

import (
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"
)

// ErrTTLUnsupported is returned when the platform cannot set the socket TTL.
var ErrTTLUnsupported = errors.New("smarttun: setting the socket TTL is not supported on this platform")

// maxPending bounds how many fragments of one handshake message are held
// while waiting for the last one. A DTLS flight has at most a handful of
// messages; a message split into more than this is flushed as it comes.
const maxPending = 256

// FakeProvider returns the payload of the fake datagram sent before the first
// handshake datagram for strategy "fake". It must be a complete DTLS record
// shaped like a browser ClientHello. Nil disables the fake.
type FakeProvider func() []byte

// Options are the runtime pieces of a Shaper besides its Config.
type Options struct {
	// Fake supplies the fake ClientHello record. Nil falls back to a
	// synthetic DTLS ClientHello record built by SyntheticClientHello.
	Fake FakeProvider
	// Rand is the randomness source for junk datagrams. Nil uses the
	// global math/rand/v2 source.
	Rand *rand.Rand
	// Delay, when > 0, is waited between the fragments of one message (and
	// between the prelude datagrams and the handshake). Tests use it to
	// observe the order; zero sends back to back.
	Delay time.Duration
	// OnSend, when set, is called for every datagram the shaper writes, in
	// order, with the payload and the TTL it was sent with (0 = socket
	// default). Tests and diagnostics use it.
	OnSend func(payload []byte, ttl int)
}

// Shaper wraps the outer UDP socket of a WebRTC session and reshapes the
// DTLS handshake written to it. Reads and all non-handshake writes pass
// straight through to the wrapped socket.
type Shaper struct {
	cfg  Config
	opts Options
	conn net.PacketConn
	// rawConn is the underlying *net.UDPConn when the wrapped socket is
	// one, so the shaper can change its TTL (setsockopt) around the fake.
	rawConn *net.UDPConn

	// writeMu serialises the shaped writes (prelude, fragments of one
	// message, the TTL change). Non-handshake writes (STUN, application
	// data) take the read side for the duration of the syscall only: they
	// never observe the temporarily lowered TTL of the fake, and they do
	// not wait for one another. It is never taken by ReadFrom.
	writeMu sync.RWMutex
	// preludeSent is set once junk and fake have been sent for this
	// connection.
	preludeSent bool
	// pending holds the fragments of the handshake message being collected
	// for reordering.
	pending [][]byte
	// pendingSeq identifies the message pending belongs to.
	pendingSeq   uint16
	hasPending   bool
	origTTL      int
	origTTLKnown bool

	// counters, read by tests and diagnostics.
	shaped, reordered, fakes, junk int
}

// New wraps conn. A config whose strategy resolves to "off" on goos returns
// conn itself unchanged: plain TUN.
func New(conn net.PacketConn, cfg Config, goos string, opts Options) (net.PacketConn, *Shaper) {
	eff := cfg.Effective(goos)
	if eff.Strategy == StrategyOff {
		return conn, nil
	}
	s := &Shaper{cfg: eff, opts: opts, conn: conn}
	if uc, ok := conn.(*net.UDPConn); ok {
		s.rawConn = uc
	}
	return s, s
}

// Config returns the resolved configuration.
func (s *Shaper) Config() Config { return s.cfg }

// Stats returns the shaping counters.
func (s *Shaper) Stats() (shaped, reordered, fakes, junk int) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.shaped, s.reordered, s.fakes, s.junk
}

// ReadFrom reads one datagram from the wrapped socket. Incoming datagrams
// are never modified.
func (s *Shaper) ReadFrom(p []byte) (int, net.Addr, error) { return s.conn.ReadFrom(p) }

// ReadFromAddrPort implements pion/ice's AddrPortReaderWriter so the UDPMux
// keeps its allocation-free read path.
func (s *Shaper) ReadFromAddrPort(p []byte) (int, netip.AddrPort, error) {
	if rw, ok := s.conn.(interface {
		ReadFromAddrPort([]byte) (int, netip.AddrPort, error)
	}); ok {
		return rw.ReadFromAddrPort(p)
	}
	n, addr, err := s.conn.ReadFrom(p)
	if err != nil {
		return n, netip.AddrPort{}, err
	}
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return n, netip.AddrPort{}, fmt.Errorf("smarttun: unexpected address type %T", addr)
	}
	return n, ua.AddrPort(), nil
}

// WriteTo sends one datagram. DTLS handshake records are shaped; everything
// else is written unchanged.
func (s *Shaper) WriteTo(p []byte, addr net.Addr) (int, error) {
	rec, isHandshake := parseHandshakeRecord(p)
	if !isHandshake {
		s.writeMu.RLock()
		n, err := s.conn.WriteTo(p, addr)
		s.writeMu.RUnlock()
		return n, err
	}
	// Copy: the caller may reuse p as soon as WriteTo returns, while the
	// fragments may be held for reordering.
	buf := append([]byte(nil), p...)
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.preludeLocked(addr); err != nil {
		return 0, err
	}
	s.shaped++
	if s.cfg.Reorders() {
		return len(p), s.reorderLocked(rec, buf, addr)
	}
	if _, err := s.conn.WriteTo(buf, addr); err != nil {
		return 0, err
	}
	s.notify(buf, 0)
	if s.opts.Delay > 0 {
		s.writeMu.Unlock()
		time.Sleep(s.opts.Delay)
		s.writeMu.Lock()
	}
	return len(p), nil
}

// WriteToAddrPort implements pion/ice's AddrPortReaderWriter. When the
// datagram is not a handshake record it goes out through the underlying
// socket's allocation-free path.
func (s *Shaper) WriteToAddrPort(p []byte, addr netip.AddrPort) (int, error) {
	if _, ok := parseHandshakeRecord(p); !ok {
		s.writeMu.RLock()
		defer s.writeMu.RUnlock()
		if rw, ok := s.conn.(interface {
			WriteToAddrPort([]byte, netip.AddrPort) (int, error)
		}); ok {
			return rw.WriteToAddrPort(p, addr)
		}
		return s.conn.WriteTo(p, net.UDPAddrFromAddrPort(addr))
	}
	return s.WriteTo(p, net.UDPAddrFromAddrPort(addr))
}

// Close closes the wrapped socket.
func (s *Shaper) Close() error { return s.conn.Close() }

// LocalAddr returns the wrapped socket's local address.
func (s *Shaper) LocalAddr() net.Addr { return s.conn.LocalAddr() }

// SetDeadline passes through to the wrapped socket.
func (s *Shaper) SetDeadline(t time.Time) error { return s.conn.SetDeadline(t) }

// SetReadDeadline passes through to the wrapped socket.
func (s *Shaper) SetReadDeadline(t time.Time) error { return s.conn.SetReadDeadline(t) }

// SetWriteDeadline passes through to the wrapped socket. Like the wrapped
// socket, the deadline applies to the whole socket, not one write.
func (s *Shaper) SetWriteDeadline(t time.Time) error { return s.conn.SetWriteDeadline(t) }

// preludeLocked sends the junk datagrams and the fake ClientHello once, right
// before the first real handshake datagram. The caller holds writeMu.
func (s *Shaper) preludeLocked(addr net.Addr) error {
	if s.preludeSent {
		return nil
	}
	s.preludeSent = true
	for i := 0; i < s.cfg.Junk(); i++ {
		junk := s.junkDatagram()
		if _, err := s.conn.WriteTo(junk, addr); err != nil {
			return fmt.Errorf("smarttun: junk datagram: %w", err)
		}
		s.junk++
		s.notify(junk, 0)
	}
	if s.cfg.SendsFake() {
		fake := s.fakeRecord()
		if fake != nil {
			if err := s.writeWithTTLLocked(fake, addr, s.cfg.FakeTTL); err != nil {
				return err
			}
			s.fakes++
			s.notify(fake, s.cfg.FakeTTL)
		}
	}
	return nil
}

// writeWithTTLLocked writes payload with the socket TTL temporarily set to
// ttl. The TTL is restored before returning, also on error. When the socket
// TTL cannot be changed the payload is sent with the default TTL: a fake
// that reaches the server is harmless (the server drops a stray ClientHello
// for an unknown ufrag), so the strategy still works, just less stealthily.
func (s *Shaper) writeWithTTLLocked(payload []byte, addr net.Addr, ttl int) error {
	if s.rawConn == nil {
		_, err := s.conn.WriteTo(payload, addr)
		return err
	}
	restore, err := s.setTTL(ttl)
	if err != nil {
		_, werr := s.conn.WriteTo(payload, addr)
		return werr
	}
	defer restore()
	_, werr := s.conn.WriteTo(payload, addr)
	return werr
}

// reorderLocked buffers the fragments of one handshake message and sends them
// in reverse order once the last fragment arrives (offset+length == message
// length). The caller holds writeMu.
func (s *Shaper) reorderLocked(rec handshakeRecord, buf []byte, addr net.Addr) error {
	if s.hasPending && rec.msgSeq != s.pendingSeq {
		// A new message started before the previous one completed (a lost
		// fragment or a retransmission): flush what we have in reverse so
		// nothing is held back, then start collecting the new message.
		if err := s.flushPendingLocked(addr); err != nil {
			return err
		}
	}
	if !s.hasPending {
		s.hasPending = true
		s.pendingSeq = rec.msgSeq
	}
	if len(s.pending) >= maxPending {
		// Unreasonably fragmented message: flush and send this fragment
		// right away instead of buffering without bound.
		if err := s.flushPendingLocked(addr); err != nil {
			return err
		}
		return s.writeFragmentLocked(buf, addr)
	}
	s.pending = append(s.pending, buf)
	if !rec.complete() {
		return nil
	}
	return s.flushPendingLocked(addr)
}

// flushPendingLocked writes the buffered fragments in reverse order. The
// caller holds writeMu.
func (s *Shaper) flushPendingLocked(addr net.Addr) error {
	frags := s.pending
	s.pending = nil
	s.hasPending = false
	for i := len(frags) - 1; i >= 0; i-- {
		if err := s.writeFragmentLocked(frags[i], addr); err != nil {
			return err
		}
	}
	if len(frags) > 1 {
		s.reordered++
	}
	return nil
}

func (s *Shaper) writeFragmentLocked(buf []byte, addr net.Addr) error {
	if _, err := s.conn.WriteTo(buf, addr); err != nil {
		return err
	}
	s.notify(buf, 0)
	if s.opts.Delay > 0 {
		s.writeMu.Unlock()
		time.Sleep(s.opts.Delay)
		s.writeMu.Lock()
	}
	return nil
}

func (s *Shaper) notify(payload []byte, ttl int) {
	if s.opts.OnSend != nil {
		s.opts.OnSend(append([]byte(nil), payload...), ttl)
	}
}

// junkDatagram returns a random datagram of 40..200 bytes. It is not a valid
// STUN or DTLS record, so the server's UDPMux drops it without creating a
// session (the junk is for the in-path DPI, not for the server).
func (s *Shaper) junkDatagram() []byte {
	rng := s.opts.Rand
	next := rand.IntN
	if rng != nil {
		next = rng.IntN
	}
	n := 40 + next(161)
	b := make([]byte, n)
	for i := range b {
		if rng != nil {
			b[i] = byte(rng.IntN(256))
		} else {
			b[i] = byte(rand.IntN(256))
		}
	}
	// Make sure the first byte is never the STUN magic 0x00/0x01 (the
	// server's IsMessage check) or a DTLS content type the server would
	// try to parse: a random byte outside 20..23 and 0..3.
	b[0] = byte(0x80 + next(0x40))
	return b
}

// fakeRecord returns the fake ClientHello record: the provider's payload, or
// a synthetic DTLS 1.2 ClientHello record.
func (s *Shaper) fakeRecord() []byte {
	if s.opts.Fake != nil {
		if b := s.opts.Fake(); len(b) > 0 {
			return b
		}
	}
	return SyntheticClientHello()
}

// SyntheticClientHello builds a DTLS 1.2 record carrying a handshake
// ClientHello with a Chrome-like extension layout. It is only a fallback for
// the fake datagram when no captured browser ClientHello is available; the
// real fake uses a captured Chrome/Firefox hello (see FakeFromClientHello).
func SyntheticClientHello() []byte {
	const (
		verMajor = 0xfe
		verMinor = 0xfd
	)
	body := make([]byte, 0, 140)
	body = append(body, verMajor, verMinor)                 // client_version
	body = append(body, make([]byte, 32)...)                // random
	body = append(body, 0)                                  // session_id length
	body = append(body, 0)                                  // cookie length
	body = append(body, 0x00, 0x04, 0xc0, 0x2b, 0xc0, 0x2f) // cipher suites
	body = append(body, 0x01, 0x00)                         // compression methods
	ext := make([]byte, 0, 80)
	add := func(typ uint16, data ...byte) {
		ext = append(ext, byte(typ>>8), byte(typ))
		ext = append(ext, byte(len(data)>>8), byte(len(data)))
		ext = append(ext, data...)
	}
	add(0x000a, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18)                                                 // supported_groups
	add(0x000b, 0x00, 0x02, 0x01, 0x00)                                                                         // ec_point_formats
	add(0x000d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01)                                     // signature_algorithms
	add(0x0010, 0x00, 0x10, 0x00, 0x0e, 0x06, 'g', 'e', 'b', 'r', 't', 'c', 0x08, 'w', 'e', 'b', 'r', 't', 'c') // application_layer_protocol_negotiation
	add(0x0017)                                                                                                 // extended_master_secret
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)

	hs := make([]byte, 0, handshakeHeaderLen+len(body))
	hs = append(hs, handshakeTypeClientHello)
	hs = append(hs, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, 0, 0)                                                     // message_seq
	hs = append(hs, 0, 0, 0)                                                  // fragment_offset
	hs = append(hs, byte(len(body)>>16), byte(len(body)>>8), byte(len(body))) // fragment_length
	hs = append(hs, body...)

	rec := make([]byte, 0, recordHeaderLen+len(hs))
	rec = append(rec, contentTypeHandshake, verMajor, verMinor, 0, 0, 0, 0, 0, 0, 0, 0)
	rec = append(rec, byte(len(hs)>>8), byte(len(hs)))
	rec = append(rec, hs...)
	return rec
}

var _ = io.EOF
