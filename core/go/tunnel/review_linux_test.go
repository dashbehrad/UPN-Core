//go:build linux

package tunnel

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestParseIPRouteDefault covers H12: the old parser rejected a default route
// without "via" (PPPoE, mobile broadband, cloud DHCP) and the /proc fallback
// compared the Mask column with the flag value, so a bypass route could not be
// built and the tunnel's own UDP was routed into the tunnel.
func TestParseIPRouteDefault(t *testing.T) {
	cases := []struct {
		name string
		out  string
		skip string
		gw   string
		dev  string
		ok   bool
	}{
		{
			name: "via and dev",
			out:  "default via 192.168.1.1 dev eth0 proto dhcp metric 100\n",
			gw:   "192.168.1.1", dev: "eth0", ok: true,
		},
		{
			name: "on-link default without via",
			out:  "default dev ppp0 scope link\n",
			gw:   "", dev: "ppp0", ok: true,
		},
		{
			name: "skip loopback and tunnel device",
			out:  "default dev lo scope link\ndefault via 10.0.0.1 dev upn0\ndefault via 192.168.0.1 dev wlan0\n",
			skip: "upn0",
			gw:   "192.168.0.1", dev: "wlan0", ok: true,
		},
		{
			name: "only the tunnel device",
			out:  "default via 10.88.0.1 dev upn0\n",
			skip: "upn0", ok: false,
		},
		{
			name: "no default route",
			out:  "10.0.0.0/8 dev eth0 scope link\n",
			ok:   false,
		},
	}
	for _, tc := range cases {
		gw, dev, ok := parseIPRouteDefault(tc.out, tc.skip)
		if ok != tc.ok || gw != tc.gw || dev != tc.dev {
			t.Errorf("%s: parseIPRouteDefault = (%q, %q, %v), want (%q, %q, %v)", tc.name, gw, dev, ok, tc.gw, tc.dev, tc.ok)
		}
	}
}

// TestParseProcNetRoute covers the /proc/net/route fallback with real column
// layouts: header line, a default route with a gateway, an on-link default
// (RTF_UP only, gateway 00000000), a second default with a higher metric, and
// the tunnel device which must be skipped.
func TestParseProcNetRoute(t *testing.T) {
	header := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
	row := func(iface, dest, gw, flags, metric, mask string) string {
		return iface + "\t" + dest + "\t" + gw + "\t" + flags + "\t0\t0\t" + metric + "\t" + mask + "\t0\t0\t0\n"
	}
	table := header +
		row("upn0", "00000000", "0101580A", "0003", "0", "00000000") + // tunnel default, skip
		row("eth0", "0001580A", "00000000", "0001", "100", "0000FFFF") + // subnet route
		row("eth0", "00000000", "0101A8C0", "0003", "600", "00000000") + // default via 192.168.1.1, metric 600
		row("wlan0", "00000000", "0101A8C0", "0003", "300", "00000000") + // default via 192.168.1.1, metric 300
		row("wwan0", "00000000", "00000000", "0001", "50", "00000000") // on-link default, lowest metric
	gw, dev, ok := parseProcNetRoute(table, "upn0")
	if !ok || gw != "" || dev != "wwan0" {
		t.Fatalf("parseProcNetRoute = (%q, %q, %v), want (\"\", \"wwan0\", true)", gw, dev, ok)
	}
	// Without the on-link row the lowest metric gateway route wins.
	noOnLink := header +
		row("eth0", "00000000", "0101A8C0", "0003", "600", "00000000") +
		row("wlan0", "00000000", "0101A8C0", "0003", "300", "00000000")
	gw, dev, ok = parseProcNetRoute(noOnLink, "upn0")
	if !ok || gw != "192.168.1.1" || dev != "wlan0" {
		t.Fatalf("parseProcNetRoute = (%q, %q, %v), want (192.168.1.1, wlan0, true)", gw, dev, ok)
	}
	// The mask column is not the flag value: a default route with mask
	// 00000000 and flags 0003 is what the kernel actually prints.
	if gw, dev, ok := parseProcNetRoute(header+row("eth0", "00000000", "0101A8C0", "0003", "0", "00000000"), ""); !ok || gw != "192.168.1.1" || dev != "eth0" {
		t.Fatalf("parseProcNetRoute (real layout) = (%q, %q, %v)", gw, dev, ok)
	}
	if _, _, ok := parseProcNetRoute(header+row("upn0", "00000000", "0101A8C0", "0003", "0", "00000000"), "upn0"); ok {
		t.Fatal("the skipped interface must not be returned")
	}
}

func TestBypassRouteArgs(t *testing.T) {
	got := strings.Join(bypassRouteArgs("203.0.113.5", "192.168.1.1", "eth0"), " ")
	want := "route replace 203.0.113.5/32 via 192.168.1.1 dev eth0"
	if got != want {
		t.Fatalf("bypassRouteArgs = %q, want %q", got, want)
	}
	got = strings.Join(bypassRouteArgs("203.0.113.5", "", "ppp0"), " ")
	want = "route replace 203.0.113.5/32 dev ppp0"
	if got != want {
		t.Fatalf("on-link bypassRouteArgs = %q, want %q", got, want)
	}
}

// TestLinuxTunnelUsesHalfRoutesAndBlocksIPv6 locks H9/H11: the catch-all is
// two /1 routes (the host's default route is never replaced or deleted) and
// IPv6 is black-holed with unreachable routes while the tunnel is up.
func TestLinuxTunnelUsesHalfRoutesAndBlocksIPv6(t *testing.T) {
	src, err := os.ReadFile("tunnel_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	for _, bad := range []string{`"route", "replace", "default"`, `"route", "del", "default"`} {
		if strings.Contains(body, bad) {
			t.Errorf("tunnel_linux.go still contains %s; the host default route must not be replaced or deleted (H11)", bad)
		}
	}
	if !strings.Contains(body, `"route", "replace", half, "dev", name`) {
		t.Error("tunnel_linux.go must install the catch-all as /1 halves (H11)")
	}
	if !strings.Contains(body, `"route", "del", half, "dev", d.name`) {
		t.Error("Close must remove the /1 halves (H11)")
	}
	if !strings.Contains(body, `"unreachable", half`) {
		t.Error("tunnel_linux.go must black-hole IPv6 with unreachable routes (H9)")
	}
	if !strings.Contains(body, "applySystemDNS") || !strings.Contains(body, "d.dns.restore()") {
		t.Error("tunnel_linux.go must apply the tunnel DNS and restore it on Close (H10)")
	}
	if strings.Join(tunnelRouteHalves, ",") != "0.0.0.0/1,128.0.0.0/1" {
		t.Errorf("tunnelRouteHalves = %v", tunnelRouteHalves)
	}
	if strings.Join(ipv6BlockHalves, ",") != "::/1,8000::/1" {
		t.Errorf("ipv6BlockHalves = %v", ipv6BlockHalves)
	}
	// The bypass must abort activation when no default route exists or a
	// bypass route fails (H12).
	if !strings.Contains(body, "no IPv4 default route found to reach the server endpoints") {
		t.Error("platformActivate must abort when there is no default route for the bypass (H12)")
	}
}

// TestSystemDNSResolvConfFallback covers H10 without systemd-resolved: the
// resolver is pointed at the tunnel servers, the original file is restored
// byte for byte, and a file that did not exist is removed again.
func TestSystemDNSResolvConfFallback(t *testing.T) {
	if _, err := exec.LookPath("resolvectl"); err == nil {
		t.Skip("resolvectl is installed; applySystemDNS would use systemd-resolved")
	}
	dir := t.TempDir()
	old := resolvConfPath
	t.Cleanup(func() { resolvConfPath = old })
	resolvConfPath = filepath.Join(dir, "resolv.conf")
	original := "# generated\nnameserver 192.168.1.1\nsearch lan\n"
	if err := os.WriteFile(resolvConfPath, []byte(original), 0644); err != nil {
		t.Fatal(err)
	}

	st, err := applySystemDNS([]string{"10.88.0.1", "9.9.9.9", "not-an-ip", "10.88.0.1"}, "upn0")
	if err != nil {
		t.Fatalf("applySystemDNS: %v", err)
	}
	if st == nil || st.mode != "resolvconf" {
		t.Fatalf("applySystemDNS mode = %+v, want resolvconf", st)
	}
	got, err := os.ReadFile(resolvConfPath)
	if err != nil {
		t.Fatal(err)
	}
	want := "nameserver 10.88.0.1\nnameserver 9.9.9.9\n"
	if string(got) != want {
		t.Fatalf("resolv.conf = %q, want %q (IPv6/invalid entries filtered, duplicates removed)", got, want)
	}
	st.restore()
	st.restore() // idempotent
	got, err = os.ReadFile(resolvConfPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != original {
		t.Fatalf("resolv.conf after restore = %q, want the original %q", got, original)
	}

	// No original file: restore removes what was written.
	if err := os.Remove(resolvConfPath); err != nil {
		t.Fatal(err)
	}
	st2, err := applySystemDNS([]string{"10.88.0.1"}, "upn0")
	if err != nil {
		t.Fatalf("applySystemDNS (no file): %v", err)
	}
	if st2 == nil || st2.existed {
		t.Fatalf("systemDNS = %+v, want existed=false", st2)
	}
	st2.restore()
	if _, err := os.Stat(resolvConfPath); !os.IsNotExist(err) {
		t.Fatalf("resolv.conf still exists after restore of a file that did not exist: %v", err)
	}

	// No IPv4 servers: nothing to do.
	st3, err := applySystemDNS([]string{"", "::1"}, "upn0")
	if err != nil || st3 != nil {
		t.Fatalf("applySystemDNS(no v4) = (%v, %v), want (nil, nil)", st3, err)
	}
	var nilDNS *systemDNS
	nilDNS.restore() // must not panic
}
