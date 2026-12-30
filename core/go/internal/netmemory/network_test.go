package netmemory

import (
	"testing"
	"time"
)

func TestMobileKey(t *testing.T) {
	cases := []struct {
		iface, gateway, local, want string
	}{
		{"wlan0", "192.168.1.1", "192.168.1.23", "wlan0:192.168.1.1"},
		{"", "172.20.10.1", "172.20.10.2", "gw:172.20.10.1"},
		{"wlan0", "", "192.168.1.23", "wlan0.192.168.1.0/24"},
		{"wlan0", "0.0.0.0", "192.168.1.23", "wlan0.192.168.1.0/24"},
		{"wlan0", "0.0.0.0", "", "wlan0"},
		{" wlan0 ", " 10.0.0.1 ", "", "wlan0:10.0.0.1"},
		{"", "", "", DefaultNetworkKey},
		{"", "not-an-ip", "", DefaultNetworkKey},
		{"wlan0", "not-an-ip", "not-an-ip", "wlan0"},
		{"rmnet_data0", "10.64.64.64", "10.1.2.3", "rmnet_data0:10.64.64.64"},
	}
	for _, tc := range cases {
		if got := MobileKey(tc.iface, tc.gateway, tc.local); got != tc.want {
			t.Errorf("MobileKey(%q, %q, %q) = %q, want %q", tc.iface, tc.gateway, tc.local, got, tc.want)
		}
	}
}

func TestCurrentNetworkEnvOverride(t *testing.T) {
	t.Setenv(NetworkKeyEnv, " home-wifi ")
	if got := CurrentNetwork(); got != "home-wifi" {
		t.Fatalf("CurrentNetwork with override = %q, want home-wifi", got)
	}
}

func TestCurrentNetworkFallsBackToDefault(t *testing.T) {
	t.Setenv(NetworkKeyEnv, "")
	got := CurrentNetwork()
	if got == "" {
		t.Fatal("CurrentNetwork returned an empty key")
	}
	// On a Linux test host with a default route the key is iface:gateway;
	// without one it is the default bucket. Either way it must be a usable,
	// whitespace-free key.
	if got != DefaultNetworkKey {
		if iface, gw := defaultRoute(); iface == "" && gw == "" {
			t.Fatalf("CurrentNetwork = %q, but defaultRoute reported none", got)
		}
	}
}

func TestParseWindowsRoutePrint(t *testing.T) {
	out := `===========================================================================
Interface List
  9...00 15 5d 01 02 03 ......Hyper-V Virtual Ethernet Adapter
===========================================================================

IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.23     25
        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331
===========================================================================
`
	iface, gw := parseWindowsRoutePrint(out)
	if iface != "" || gw != "192.168.1.1" {
		t.Fatalf("parseWindowsRoutePrint = (%q, %q), want (\"\", 192.168.1.1)", iface, gw)
	}
	if _, gw := parseWindowsRoutePrint("no routes here\n"); gw != "" {
		t.Fatalf("parseWindowsRoutePrint on empty output = %q, want empty", gw)
	}
}

func TestCurrentNetworkCachesProbeForTTL(t *testing.T) {
	t.Setenv(NetworkKeyEnv, "")
	InvalidateNetworkCache()
	t.Cleanup(InvalidateNetworkCache)
	calls := 0
	networkCacheMu.Lock()
	origFn, origNow := networkCacheFn, networkNow
	now := time.Unix(1000, 0)
	networkCacheFn = func() (string, string) {
		calls++
		return "eth0", "192.168.1.1"
	}
	networkNow = func() time.Time { return now }
	networkCacheMu.Unlock()
	t.Cleanup(func() {
		networkCacheMu.Lock()
		networkCacheFn, networkNow = origFn, origNow
		networkCacheVal, networkCacheTime = "", time.Time{}
		networkCacheMu.Unlock()
	})

	if got := CurrentNetwork(); got != "eth0:192.168.1.1" {
		t.Fatalf("CurrentNetwork = %q, want eth0:192.168.1.1", got)
	}
	now = now.Add(NetworkCacheTTL - time.Second)
	if got := CurrentNetwork(); got != "eth0:192.168.1.1" || calls != 1 {
		t.Fatalf("cached CurrentNetwork = %q after %d probe(s), want 1 probe", got, calls)
	}
	// A network change is picked up once the TTL expires.
	now = now.Add(2 * time.Second)
	networkCacheMu.Lock()
	networkCacheFn = func() (string, string) {
		calls++
		return "wlan0", "10.0.0.1"
	}
	networkCacheMu.Unlock()
	if got := CurrentNetwork(); got != "wlan0:10.0.0.1" || calls != 2 {
		t.Fatalf("CurrentNetwork after TTL = %q after %d probe(s), want wlan0:10.0.0.1 after 2", got, calls)
	}
	// Explicit invalidation forces a fresh probe.
	InvalidateNetworkCache()
	_ = CurrentNetwork()
	if calls != 3 {
		t.Fatalf("probes after InvalidateNetworkCache = %d, want 3", calls)
	}
}
