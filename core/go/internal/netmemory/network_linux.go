//go:build linux

package netmemory

import (
	"bufio"
	"net"
	"os"
	"strconv"
	"strings"
)

// defaultRoute reads the IPv4 default route from /proc/net/route: the
// interface name and the gateway ("eth0", "192.168.1.1"). A default route
// without a gateway (a point-to-point link) reports only the interface.
func defaultRoute() (iface, gateway string) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return "", ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false // header line
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		if fields[1] != "00000000" { // destination 0.0.0.0 = default route
			continue
		}
		return fields[0], parseProcHexIPv4(fields[2])
	}
	return "", ""
}

// parseProcHexIPv4 decodes the host-byte-order hex address used by
// /proc/net/route ("0101A8C0" is 192.168.1.1 on little-endian hosts, which
// is every platform UPN ships for). The zero address yields "".
func parseProcHexIPv4(s string) string {
	v, err := strconv.ParseUint(strings.TrimSpace(s), 16, 32)
	if err != nil {
		return ""
	}
	ip := net.IPv4(byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
	if ip.Equal(net.IPv4zero) {
		return ""
	}
	return ip.String()
}
