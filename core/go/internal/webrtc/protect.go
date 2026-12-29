package webrtc

import "net"

// protectSocketFD calls fn with the raw file descriptor of c. The descriptor
// is only valid while fn runs, which is what Android's VpnService.protect(fd)
// needs: it marks the socket so its traffic bypasses the VPN interface.
func protectSocketFD(c *net.UDPConn, fn func(fd int) error) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var fnErr error
	if err := raw.Control(func(fd uintptr) { fnErr = fn(int(fd)) }); err != nil {
		return err
	}
	return fnErr
}
