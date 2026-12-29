package tunnel

import (
	"strings"
	"testing"
)

func TestParseIPv4CIDR(t *testing.T) {
	ip, prefix, err := ParseIPv4CIDR("10.88.0.3/24")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ip.String() != "10.88.0.3" || prefix != 24 {
		t.Fatalf("got %s/%d", ip, prefix)
	}
	for _, bad := range []string{"", "10.88.0.3", "fd88::2/64", "not-an-ip/24", "10.88.0.3/33"} {
		if _, _, err := ParseIPv4CIDR(bad); err == nil {
			t.Errorf("ParseIPv4CIDR(%q) should fail", bad)
		}
	}
}

func TestIPv4MaskString(t *testing.T) {
	cases := map[int]string{0: "0.0.0.0", 8: "255.0.0.0", 24: "255.255.255.0", 32: "255.255.255.255"}
	for p, want := range cases {
		got, err := IPv4MaskString(p)
		if err != nil || got != want {
			t.Errorf("mask(%d) = %q, %v; want %q", p, got, err, want)
		}
	}
	if _, err := IPv4MaskString(33); err == nil {
		t.Error("mask(33) should fail")
	}
}

func TestGatewayForLease(t *testing.T) {
	if g := gatewayFor("10.88.0.3/24"); g != "10.88.0.1" {
		t.Errorf("gatewayFor = %q, want 10.88.0.1", g)
	}
	if g := gatewayFor("10.0.5.9/16"); g != "10.0.0.1" {
		t.Errorf("gatewayFor = %q, want 10.0.0.1", g)
	}
	if g := gatewayFor("garbage"); g != "" {
		t.Errorf("gatewayFor(garbage) = %q", g)
	}
}

func planCommands(p WindowsPlan) string {
	var b strings.Builder
	for _, c := range p.Base {
		b.WriteString(c.String())
		b.WriteString("\n")
	}
	for _, c := range p.Routes {
		b.WriteString(c.String())
		b.WriteString("\n")
	}
	return b.String()
}

func TestBuildWindowsPlanDefaultRoute(t *testing.T) {
	cfg := Config{
		IPv4CIDR:     "10.88.0.7/24",
		MTU:          1100,
		Gateway:      "10.88.0.1",
		DNS:          []string{"10.88.0.1", "1.1.1.1"},
		DefaultRoute: true,
		BypassIPs:    []string{"203.0.113.5"},
	}
	p, err := BuildWindowsPlan(cfg)
	if err != nil {
		t.Fatalf("BuildWindowsPlan: %v", err)
	}
	if p.AdapterName != "UPN" || p.IPv4Address != "10.88.0.7" || p.IPv4Mask != "255.255.255.0" || p.IPv4Prefix != 24 {
		t.Fatalf("unexpected plan header: %+v", p)
	}
	all := planCommands(p)
	wants := []string{
		// static address, no gateway on the adapter itself
		`netsh interface ipv4 set address name=UPN source=static address=10.88.0.7 mask=255.255.255.0 gateway=none store=active`,
		// MTU
		`netsh interface ipv4 set subinterface UPN mtu=1100 store=active`,
		// IPv6 binding disabled (optional step)
		`Disable-NetAdapterBinding -Name 'UPN' -ComponentID ms_tcpip6`,
		// DNS primary + secondary
		`netsh interface ipv4 set dnsservers name=UPN source=static address=10.88.0.1 register=none validate=no`,
		`netsh interface ipv4 add dnsservers name=UPN address=1.1.1.1 index=2 validate=no`,
		// catch-all as two /1 halves, never 0.0.0.0/0 on the adapter
		`netsh interface ipv4 add route prefix=0.0.0.0/1 interface=UPN nexthop=0.0.0.0 metric=1 store=active`,
		`netsh interface ipv4 add route prefix=128.0.0.0/1 interface=UPN nexthop=0.0.0.0 metric=1 store=active`,
	}
	for _, w := range wants {
		if !strings.Contains(all, w) {
			t.Errorf("plan is missing command:\n  %s\nfull plan:\n%s", w, all)
		}
	}
	if strings.Contains(all, "prefix=0.0.0.0/0") {
		t.Errorf("plan must not install 0.0.0.0/0 on the adapter:\n%s", all)
	}
	if len(p.Routes) != 2 {
		t.Errorf("expected 2 route commands, got %d", len(p.Routes))
	}
	if len(p.BypassIPs) != 1 || p.BypassIPs[0] != "203.0.113.5" {
		t.Errorf("bypass IPs not carried into plan: %v", p.BypassIPs)
	}
	// The IPv6 binding step must be optional so a missing cmdlet never fails
	// the activation.
	foundOptional := false
	for _, c := range p.Base {
		if strings.HasPrefix(c.Name, "powershell") && c.Optional {
			foundOptional = true
		}
	}
	if !foundOptional {
		t.Error("IPv6 binding step should be optional")
	}
}

func TestBuildWindowsPlanHostOnly(t *testing.T) {
	p, err := BuildWindowsPlan(Config{IPv4CIDR: "10.88.0.3/24", MTU: 1100, DefaultRoute: false})
	if err != nil {
		t.Fatalf("BuildWindowsPlan: %v", err)
	}
	if len(p.Routes) != 1 {
		t.Fatalf("host-only plan should have one route, got %d", len(p.Routes))
	}
	want := `netsh interface ipv4 add route prefix=10.88.0.1/32 interface=UPN nexthop=0.0.0.0 metric=1 store=active`
	if p.Routes[0].String() != want {
		t.Errorf("route = %q, want %q", p.Routes[0].String(), want)
	}
	// No DNS step when no resolver is configured.
	for _, c := range p.Base {
		if strings.Contains(c.String(), "dnsservers") {
			t.Errorf("unexpected DNS command without DNS servers: %s", c.String())
		}
	}
}

func TestWindowsReconfigureAndBypass(t *testing.T) {
	p, err := BuildWindowsPlan(Config{IPv4CIDR: "10.88.0.3/24", MTU: 1100, DefaultRoute: true})
	if err != nil {
		t.Fatal(err)
	}
	c, err := p.ReconfigureCommand("10.88.0.9/24")
	if err != nil {
		t.Fatal(err)
	}
	want := `netsh interface ipv4 set address name=UPN source=static address=10.88.0.9 mask=255.255.255.0 gateway=none store=active`
	if c.String() != want {
		t.Errorf("reconfigure = %q, want %q", c.String(), want)
	}
	if _, err := p.ReconfigureCommand("nope"); err == nil {
		t.Error("ReconfigureCommand should reject an invalid CIDR")
	}
	add := BypassRouteAdd("203.0.113.5", "192.168.1.1", 12)
	if add.Name != "route.exe" || strings.Join(add.Args, " ") != "ADD 203.0.113.5 MASK 255.255.255.255 192.168.1.1 IF 12 METRIC 1" {
		t.Errorf("bypass add = %q", add.String())
	}
	del := BypassRouteDelete("203.0.113.5")
	if del.Name != "route.exe" || strings.Join(del.Args, " ") != "DELETE 203.0.113.5 MASK 255.255.255.255" {
		t.Errorf("bypass delete = %q", del.String())
	}
}
