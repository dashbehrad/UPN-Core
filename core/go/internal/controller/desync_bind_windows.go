//go:build windows

package controller

import (
	"fmt"
	"math/bits"
	"syscall"

	"golang.org/x/sys/windows"

	"github.com/upn-network/upn/core/go/tunnel"
)

// Winsock socket option numbers for binding a socket to an interface. Both are
// 31, on different protocol levels (IPPROTO_IP and IPPROTO_IPV6).
const (
	ipUnicastIf   = 31
	ipv6UnicastIf = 31
)

// bypassTUN returns a net.Dialer Control function that pins the socket to the
// physical uplink, so the upstream sockets of Desync mode do not loop back into
// the TUN adapter that now carries the default route.
//
// On Windows the socket is pinned with IP_UNICAST_IF / IPV6_UNICAST_IF to the
// interface index of the host's IPv4 default route, skipping excludeAdapter
// (the TUN adapter). When no physical default route is found, control is nil
// and detail says why (the caller logs it): dials then fail instead of looping.
func bypassTUN(excludeAdapter string) (control func(network, address string, c syscall.RawConn) error, detail string) {
	_, ifIndex, ok, detail := tunnel.PhysicalDefaultRoute(excludeAdapter)
	if !ok || ifIndex <= 0 {
		if detail == "" {
			detail = "no physical IPv4 default route found (is the adapter the only route?)"
		}
		return nil, detail
	}
	index := uint32(ifIndex)
	// Winsock's IP_UNICAST_IF takes the interface index in network byte order
	// ("like an IP address with leading zeros"); IPV6_UNICAST_IF takes it in
	// host byte order. This mirrors what wireguard-go does on Windows.
	indexV4 := bits.ReverseBytes32(index)
	control = func(network, address string, c syscall.RawConn) error {
		family := networkFamily(network, address)
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			h := windows.Handle(fd)
			switch family {
			case 4:
				sockErr = windows.SetsockoptInt(h, windows.IPPROTO_IP, ipUnicastIf, int(indexV4))
			case 6:
				sockErr = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6UnicastIf, int(index))
			}
		}); err != nil {
			return fmt.Errorf("desync bind: control: %w", err)
		}
		if sockErr != nil {
			return fmt.Errorf("desync bind: unicast interface %d: %w", ifIndex, sockErr)
		}
		return nil
	}
	return control, fmt.Sprintf("upstream sockets pinned to interface index %d (IP_UNICAST_IF)", ifIndex)
}

// networkFamily reports the address family of a dial: 4 or 6. The network
// ("tcp", "tcp4", "tcp6", "udp", "udp4", "udp6") settles it unless it is the
// dual-stack "tcp"/"udp", where the address does.
func networkFamily(network, address string) int {
	switch network {
	case "tcp4", "udp4":
		return 4
	case "tcp6", "udp6":
		return 6
	}
	for i := 0; i < len(address); i++ {
		switch address[i] {
		case ':':
			return 6
		case '.':
			return 4
		}
	}
	return 0
}
