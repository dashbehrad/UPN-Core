//go:build linux && !android

package controller

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/upn-network/upn/core/go/tunnel"
)

// bypassTUN returns a net.Dialer Control function that binds the socket to the
// physical uplink, so the upstream sockets of Desync mode do not loop back into
// the TUN adapter that now carries the default route.
//
// On Linux the socket is bound with SO_BINDTODEVICE to the device of the host's
// IPv4 default route, skipping excludeAdapter (the TUN adapter) and loopback.
// The bind is done before connect(), in Control, because the route lookup of
// connect() is what would otherwise pick the TUN adapter.
//
// When no physical default route is found, control is nil and detail says why
// (the caller logs it): dials then fail instead of looping.
func bypassTUN(excludeAdapter string) (control func(network, address string, c syscall.RawConn) error, detail string) {
	_, iface, ok := tunnel.PhysicalDefaultRoute(excludeAdapter)
	if !ok || iface == "" {
		return nil, "no physical IPv4 default route found (is the adapter the only route?)"
	}
	control = func(network, address string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface)
		}); err != nil {
			return fmt.Errorf("desync bind: control: %w", err)
		}
		if sockErr != nil {
			return fmt.Errorf("desync bind: SO_BINDTODEVICE %s: %w", iface, sockErr)
		}
		return nil
	}
	return control, "upstream sockets bound to " + iface + " (SO_BINDTODEVICE)"
}
