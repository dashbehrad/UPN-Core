//go:build windows

package netmemory

import (
	"os/exec"
	"syscall"
)

// defaultRoute reads the IPv4 default route from `route print -4`. The
// Windows routing table lists the interface by address, not by name, so only
// the gateway is reported: CurrentNetwork turns that into "gw:<gateway>",
// which still separates one Wi-Fi network from another.
func defaultRoute() (iface, gateway string) {
	cmd := exec.Command("route", "print", "-4")
	// No console window may flash when a GUI process polls the route.
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return "", ""
	}
	return parseWindowsRoutePrint(string(out))
}
