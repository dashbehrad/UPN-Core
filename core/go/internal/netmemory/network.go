package netmemory

import (
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultNetworkKey is the bucket used when the network cannot be named.
const DefaultNetworkKey = "default"

// NetworkKeyEnv overrides the network key (tests, lab, a UI that knows the
// Wi-Fi SSID).
const NetworkKeyEnv = "UPN_NETWORK_KEY"

// CurrentNetwork names the network the client is on: the default route's
// interface and gateway ("eth0:192.168.1.1", "gw:192.168.1.1" when only the
// gateway is known), or DefaultNetworkKey when there is no default route or
// the platform cannot report it. UPN_NETWORK_KEY overrides everything.
func CurrentNetwork() string {
	if v := strings.TrimSpace(os.Getenv(NetworkKeyEnv)); v != "" {
		return v
	}
	return cachedNetwork()
}

// NetworkCacheTTL is how long a probed default route is reused. On Windows
// the probe spawns route.exe, and the UI polls stats several times a second
// while idle; a short cache keeps that cheap while still noticing a network
// change within a few seconds.
const NetworkCacheTTL = 5 * time.Second

var (
	networkCacheMu   sync.Mutex
	networkCacheVal  string
	networkCacheTime time.Time
	networkCacheFn   = defaultRoute
	networkNow       = time.Now
)

// cachedNetwork returns the current network key, re-probing the default route
// at most once per NetworkCacheTTL.
func cachedNetwork() string {
	networkCacheMu.Lock()
	defer networkCacheMu.Unlock()
	now := networkNow()
	if networkCacheVal != "" && now.Sub(networkCacheTime) < NetworkCacheTTL {
		return networkCacheVal
	}
	iface, gw := networkCacheFn()
	key := DefaultNetworkKey
	switch {
	case iface != "" && gw != "":
		key = iface + ":" + gw
	case iface != "":
		key = iface
	case gw != "":
		key = "gw:" + gw
	}
	networkCacheVal = key
	networkCacheTime = now
	return key
}

// InvalidateNetworkCache drops the cached default route so the next
// CurrentNetwork call probes again (tests, and callers that just saw the
// network change).
func InvalidateNetworkCache() {
	networkCacheMu.Lock()
	networkCacheVal = ""
	networkCacheTime = time.Time{}
	networkCacheMu.Unlock()
}

// MobileKey names the network for mobile clients, which cannot read a
// routing table from Go: it is built from the active interface, its default
// gateway and its local IPv4 address, in that order of preference.
//
//	iface + gateway      -> "wlan0:192.168.1.1"
//	gateway only         -> "gw:172.20.10.1"
//	iface + local /24    -> "wlan0.192.168.1.0/24"
//	iface only           -> "wlan0"
//	nothing              -> "default"
func MobileKey(ifaceName, gateway, localIPv4 string) string {
	iface := strings.TrimSpace(ifaceName)
	gw := parseIPv4(gateway)
	if gw != nil && !isZeroIPv4(gw) {
		if iface == "" {
			return "gw:" + gw.String()
		}
		return iface + ":" + gw.String()
	}
	if iface == "" {
		return DefaultNetworkKey
	}
	if ip := parseIPv4(localIPv4); ip != nil && !isZeroIPv4(ip) {
		return iface + "." + strconv.Itoa(int(ip[0])) + "." + strconv.Itoa(int(ip[1])) + "." + strconv.Itoa(int(ip[2])) + ".0/24"
	}
	return iface
}

func parseIPv4(s string) net.IP {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return nil
	}
	return ip.To4()
}

func isZeroIPv4(ip net.IP) bool {
	return len(ip) == 4 && ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0
}

// parseWindowsRoutePrint finds the 0.0.0.0/0.0.0.0 row of a `route print -4`
// listing and returns its gateway. The interface is listed by address only,
// so iface stays empty and CurrentNetwork reports "gw:<gateway>".
func parseWindowsRoutePrint(out string) (iface, gateway string) {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 3 {
			continue
		}
		if fields[0] != "0.0.0.0" || fields[1] != "0.0.0.0" {
			continue
		}
		gw := strings.TrimSpace(fields[2])
		if gw == "" || gw == "0.0.0.0" {
			continue
		}
		return "", gw
	}
	return "", ""
}
