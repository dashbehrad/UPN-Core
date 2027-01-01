//go:build !linux && !windows

package smarttun

// setTTL is not available on this platform: the fake is sent with the
// socket's default TTL.
func (s *Shaper) setTTL(int) (func(), error) { return nil, ErrTTLUnsupported }
