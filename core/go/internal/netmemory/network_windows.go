//go:build windows

package netmemory

import (
	"os/exec"
)

// defaultRoute reads the IPv4 default route from `route print -4`. The
// Windows routing table lists the interface by address, not by name, so only
// the gateway is reported: CurrentNetwork turns that into "gw:<gateway>",
// which still separates one Wi-Fi network from another.
func defaultRoute() (iface, gateway string) {
	out, err := exec.Command("route", "print", "-4").Output()
	if err != nil {
		return "", ""
	}
	return parseWindowsRoutePrint(string(out))
}
