package desync

import (
	"errors"
	"fmt"
	"io"
)

// sendHello sends the ClientHello hello on ops as cfg says. hello must be a
// complete TLS ClientHello record; anything else is written untouched.
//
// A failed fake send never corrupts the stream. If the fake path queued
// nothing, the whole real hello is sent with the disorder strategy. If it
// queued some bytes, those sequence numbers already hold the real bytes, so
// only the rest of the first segment and the remaining segments are written.
func sendHello(ops socketOps, hello []byte, cfg Config) error {
	cfg = cfg.Normalize()
	ch, err := ParseClientHello(hello)
	if err != nil {
		return writeFull(ops, hello)
	}
	switch cfg.Mode {
	case ModeOff:
		return writeFull(ops, hello)
	case ModeSplit, ModeDisorder:
		segments, err := Plan(ch, cfg)
		if err != nil {
			// A split mode that cannot be planned, such as sni on a hello
			// without an SNI, leaves the hello as one segment.
			return writeFull(ops, hello)
		}
		return sendSegments(ops, segments)
	case ModeFake, ModeAuto:
		committed, err := sendFake(ops, ch, cfg)
		if committed {
			return err
		}
		// The fake path did nothing: fall back to the real hello, cut as the
		// split mode says and sent with disorder.
		fallback := cfg
		fallback.Mode = ModeDisorder
		segments, perr := Plan(ch, fallback)
		if perr != nil {
			return writeFull(ops, hello)
		}
		return sendSegments(ops, segments)
	}
	return writeFull(ops, hello)
}

// sendSegments writes segments in order. A lazy segment is written with TTL 1
// and the default TTL is restored right after, so the kernel retransmits it
// after the later segments have arrived. When the socket refuses a TTL change
// the lazy trick is dropped for the rest of the hello and the segments are
// written normally.
func sendSegments(ops socketOps, segments []Segment) error {
	ttlBroken := false
	for _, s := range segments {
		lazy := s.Lazy && !ttlBroken
		if lazy {
			if err := ops.setTTL(1); err != nil {
				ttlBroken = true
				lazy = false
			}
		}
		err := writeFull(ops, s.Packet)
		if lazy {
			if rerr := ops.restoreTTL(); err == nil {
				err = rerr
				if rerr != nil {
					ttlBroken = true
				}
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// sendFake sends ch with the fake strategy. It reports whether the connection
// is committed: true means some or all of the hello's bytes were placed in the
// connection's sequence space, so the caller must not send the hello again and
// err is final; false means nothing was consumed and the caller can fall back
// to a normal send of the whole hello.
func sendFake(ops socketOps, ch *ClientHello, cfg Config) (committed bool, err error) {
	segments, err := Plan(ch, cfg)
	if err != nil {
		// A split mode that cannot be planned leaves the hello as one segment:
		// the fake prefix then replaces the whole hello.
		segments = []Segment{{Packet: ch.Raw()}}
	}
	first := segments[0].Packet
	fake, err := NewFakeClientHello(cfg.FakeSNI, ch.Len())
	if err != nil {
		return false, err
	}
	if len(fake) < len(first) {
		return false, fmt.Errorf("desync: fake ClientHello of %d bytes is shorter than the first segment of %d bytes", len(fake), len(first))
	}
	if err := ops.setTTL(int(cfg.TTL)); err != nil {
		return false, fmt.Errorf("desync: set fake TTL: %w", err)
	}
	n, ferr := ops.sendFakePrefix(fake[:len(first)], first)
	if n <= 0 {
		rerr := ops.restoreTTL()
		if ferr == nil {
			ferr = errors.New("desync: fake send queued no bytes")
		}
		return false, errors.Join(ferr, rerr)
	}
	// Committed: those n bytes of sequence space hold the real bytes now and
	// the kernel retransmits them with the restored TTL.
	rerr := ops.restoreTTL()
	if len(first) > n {
		if werr := writeFull(ops, first[n:]); werr != nil {
			return true, errors.Join(rerr, werr)
		}
	}
	if werr := sendSegments(ops, segments[1:]); werr != nil {
		return true, errors.Join(rerr, werr)
	}
	return true, rerr
}

// writeFull writes all of p to ops.
func writeFull(ops socketOps, p []byte) error {
	for len(p) > 0 {
		n, err := ops.write(p)
		if n > 0 {
			p = p[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
