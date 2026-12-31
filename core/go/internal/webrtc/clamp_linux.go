//go:build linux

package webrtc

import "syscall"

// clampControl returns a net.Dialer Control hook that lowers TCP_MAXSEG to
// mss. At the 1280 default the tunnel MTU (1100-1500, 1240 MSS at 1280) is
// below the 1500-byte Ethernet MTU, so an unclamped server-side TCP
// connection to an on-link target would send full 1460-byte segments that
// cannot fit inside the tunnel and would be dropped by the client's TUN. Clamping the MSS on the server socket makes the target
// send segments that fit.
func clampControl(mss int) func(network, address string, c syscall.RawConn) error {
	if mss <= 0 {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, mss)
		}); err != nil {
			return err
		}
		return serr
	}
}
