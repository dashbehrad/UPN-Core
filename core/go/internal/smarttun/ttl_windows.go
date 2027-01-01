//go:build windows

package smarttun

import (
	"fmt"

	"golang.org/x/sys/windows"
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
		h := windows.Handle(fd)
		if !known {
			cur, gerr := windows.GetsockoptInt(h, windows.IPPROTO_IP, windows.IP_TTL)
			if gerr != nil {
				opErr = fmt.Errorf("smarttun: read TTL: %w", gerr)
				return
			}
			orig = cur
			known = true
		}
		if serr := windows.SetsockoptInt(h, windows.IPPROTO_IP, windows.IP_TTL, ttl); serr != nil {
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
		_ = raw.Control(func(fd uintptr) {
			_ = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, windows.IP_TTL, orig)
		})
	}, nil
}
