//go:build linux

package smarttun

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// setTTL sets the IPv4 TTL of the wrapped socket to ttl and returns a
// function that restores the previous value. The caller holds the write side
// of the shaper's writeMu for the whole low-TTL window, so no shaped write
// and no non-handshake write (which takes the read side) can observe it.
func (s *Shaper) setTTL(ttl int) (func(), error) {
	raw, err := s.rawConn.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("smarttun: control socket: %w", err)
	}
	orig := s.origTTL
	known := s.origTTLKnown
	var opErr error
	if err := raw.Control(func(fd uintptr) {
		if !known {
			cur, gerr := unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL)
			if gerr != nil {
				opErr = fmt.Errorf("smarttun: read TTL: %w", gerr)
				return
			}
			orig = cur
			known = true
		}
		if serr := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, ttl); serr != nil {
			opErr = fmt.Errorf("smarttun: set TTL %d: %w", ttl, serr)
		}
	}); err != nil {
		return nil, fmt.Errorf("smarttun: control socket: %w", err)
	}
	if opErr != nil {
		return nil, opErr
	}
	s.origTTL = orig
	s.origTTLKnown = true
	return func() {
		if rerr := raw.Control(func(fd uintptr) {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, orig)
		}); rerr != nil {
			// Nothing useful to do: the next fake write reads and sets
			// the TTL again, and a non-fake write is unaffected.
			_ = rerr
		}
	}, nil
}
