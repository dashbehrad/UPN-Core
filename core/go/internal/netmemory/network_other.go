//go:build !linux && !windows

package netmemory

// defaultRoute is not implemented on this platform (Android names the network
// through MobileKey, macOS and others fall back to the default bucket):
// CurrentNetwork returns DefaultNetworkKey unless UPN_NETWORK_KEY is set.
func defaultRoute() (iface, gateway string) {
	return "", ""
}
