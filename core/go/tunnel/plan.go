package tunnel

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ParseIPv4CIDR parses an IPv4 "a.b.c.d/prefix" and rejects IPv6 or
// non-canonical input.
func ParseIPv4CIDR(s string) (net.IP, int, error) {
	s = strings.TrimSpace(s)
	ip, ipnet, err := net.ParseCIDR(s)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid IPv4 CIDR %q", s)
	}
	v4 := ip.To4()
	if v4 == nil {
		return nil, 0, fmt.Errorf("CIDR %q is not IPv4", s)
	}
	ones, bits := ipnet.Mask.Size()
	if bits != 32 || ones < 0 {
		return nil, 0, fmt.Errorf("CIDR %q has no IPv4 mask", s)
	}
	return v4, ones, nil
}

// IPv4ToUint32 converts a 4-byte IPv4 address to its host-order value.
func IPv4ToUint32(ip net.IP) uint32 {
	v4 := ip.To4()
	if v4 == nil {
		return 0
	}
	return binary.BigEndian.Uint32(v4)
}

// Uint32ToIPv4 is the inverse of IPv4ToUint32.
func Uint32ToIPv4(v uint32) net.IP {
	b := make(net.IP, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

// IPv4MaskString returns the dotted-decimal mask for a prefix length.
func IPv4MaskString(prefix int) (string, error) {
	if prefix < 0 || prefix > 32 {
		return "", fmt.Errorf("invalid IPv4 prefix length %d", prefix)
	}
	var m uint32
	if prefix > 0 {
		m = ^uint32(0) << uint(32-prefix)
	}
	return Uint32ToIPv4(m).String(), nil
}

// splitIPv4CIDR returns the address (without prefix) and the prefix length.
func splitIPv4CIDR(s string) (addr string, prefix int, err error) {
	ip, ones, err := ParseIPv4CIDR(s)
	if err != nil {
		return "", 0, err
	}
	return ip.String(), ones, nil
}

// gatewayFor returns the tunnel gateway (first host of the lease's subnet)
// when the session did not report one.
func gatewayFor(cidr string) string {
	ip, prefix, err := ParseIPv4CIDR(cidr)
	if err != nil || prefix > 30 {
		return ""
	}
	hostMask := uint32(0xffffffff) >> uint(prefix)
	gw := (IPv4ToUint32(ip) & ^hostMask) | 1
	return Uint32ToIPv4(gw).String()
}

// GatewayFor is the exported form of gatewayFor: the tunnel gateway (x.y.z.1)
// of a lease CIDR, or "" when cidr is not a usable IPv4 CIDR.
func GatewayFor(cidr string) string { return gatewayFor(cidr) }

// Command is one external command of the Windows adapter configuration plan.
type Command struct {
	Name     string
	Args     []string
	Optional bool
}

func (c Command) String() string {
	return c.Name + " " + strings.Join(c.Args, " ")
}

// WindowsPlan is the complete, deterministic command sequence that configures
// a freshly created Wintun adapter. It is pure data so the exact commands can
// be unit tested on any OS (plan_test.go).
type WindowsPlan struct {
	AdapterName string
	// IPv4Address and IPv4Mask are what netsh applies to the adapter.
	IPv4Address  string
	IPv4Mask     string
	IPv4Prefix   int
	MTU          uint16
	DNS          []string
	DefaultRoute bool
	BypassIPs    []string

	// Base runs right after the adapter exists: address, MTU, IPv6 binding
	// off, DNS, leak protection (firewall IPv6 block, NRPT DNS rule).
	Base []Command
	// Routes installs the catch-all halves (0.0.0.0/1 and 128.0.0.0/1) when
	// DefaultRoute is set, or a host route to the gateway otherwise.
	Routes []Command
	// Cleanup removes what Base added outside the adapter (the IPv6 block
	// rule and the NRPT DNS rule). Closing the Wintun adapter removes its
	// address, DNS servers and routes by itself.
	Cleanup []Command
}

// BuildWindowsPlan turns a tunnel Config into the netsh command plan.
//
// Why 0.0.0.0/1 + 128.0.0.0/1 instead of replacing 0.0.0.0/0: the physical
// default route stays in the table, the two /1 routes are more specific than
// 0.0.0.0/0 and win for every destination, and closing the Wintun adapter
// removes them automatically, so there is no window in which the machine has
// no default route if the process dies.
func BuildWindowsPlan(cfg Config) (WindowsPlan, error) {
	addr, prefix, err := splitIPv4CIDR(cfg.IPv4CIDR)
	if err != nil {
		return WindowsPlan{}, err
	}
	mask, err := IPv4MaskString(prefix)
	if err != nil {
		return WindowsPlan{}, err
	}
	name := cfg.AdapterName
	if name == "" {
		name = DefaultAdapterNameWindows
	}
	if cfg.MTU == 0 {
		cfg.MTU = 1280
	}
	p := WindowsPlan{
		AdapterName:  name,
		IPv4Address:  addr,
		IPv4Mask:     mask,
		IPv4Prefix:   prefix,
		MTU:          cfg.MTU,
		DNS:          append([]string(nil), cfg.DNS...),
		DefaultRoute: cfg.DefaultRoute,
		BypassIPs:    append([]string(nil), cfg.BypassIPs...),
	}

	// 1. Static address without a gateway: the adapter must never install a
	//    second 0.0.0.0/0 through itself.
	p.Base = append(p.Base, Command{
		Name: "netsh",
		Args: []string{"interface", "ipv4", "set", "address",
			"name=" + name, "source=static", "address=" + addr, "mask=" + mask, "gateway=none", "store=active"},
	})
	// 2. Interface MTU (1100-1280 for the WebRTC tunnel, 1280 default).
	p.Base = append(p.Base, Command{
		Name: "netsh",
		Args: []string{"interface", "ipv4", "set", "subinterface", name, fmt.Sprintf("mtu=%d", cfg.MTU), "store=active"},
	})
	// 3. The tunnel is IPv4-only: disable the IPv6 binding so Windows does not
	//    put an IPv6 default route on the adapter. Optional: if the cmdlet is
	//    unavailable the tunnel still works for IPv4.
	p.Base = append(p.Base, Command{
		Name: "powershell",
		Args: []string{"-NoProfile", "-NonInteractive", "-Command",
			fmt.Sprintf("Disable-NetAdapterBinding -Name '%s' -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue", name)},
		Optional: true,
	})
	// 4. DNS resolvers on the adapter (tunnel DNS).
	if len(cfg.DNS) > 0 && cfg.DNS[0] != "" {
		p.Base = append(p.Base, Command{
			Name: "netsh",
			Args: []string{"interface", "ipv4", "set", "dnsservers", "name=" + name,
				"source=static", "address=" + cfg.DNS[0], "register=none", "validate=no"},
		})
		for i, d := range cfg.DNS[1:] {
			if d == "" {
				continue
			}
			p.Base = append(p.Base, Command{
				Name: "netsh",
				Args: []string{"interface", "ipv4", "add", "dnsservers", "name=" + name,
					"address=" + d, fmt.Sprintf("index=%d", i+2), "validate=no"},
			})
		}
	}
	// 4b. Leak prevention (H9, H10). The tunnel carries IPv4 only and the
	//     adapter's own DNS setting does not stop Windows from asking the
	//     resolvers of other interfaces (multi-homed name resolution). Both
	//     steps are mandatory when the tunnel takes the default route: if they
	//     fail, activation fails instead of silently leaking.
	if cfg.DefaultRoute {
		p.Base = append(p.Base, windowsIPv6BlockCommand())
		p.Cleanup = append(p.Cleanup, windowsIPv6UnblockCommand())
		if cmd, ok := windowsNRPTAddCommand(cfg.DNS); ok {
			p.Base = append(p.Base, cmd)
			p.Cleanup = append(p.Cleanup, windowsNRPTRemoveCommand())
		}
	}
	// 5. Routes.
	if cfg.DefaultRoute {
		for _, half := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
			p.Routes = append(p.Routes, Command{
				Name: "netsh",
				Args: []string{"interface", "ipv4", "add", "route", "prefix=" + half,
					"interface=" + name, "nexthop=0.0.0.0", "metric=1", "store=active"},
			})
		}
	} else {
		gw := cfg.Gateway
		if gw == "" {
			gw = gatewayFor(cfg.IPv4CIDR)
		}
		if gw != "" {
			p.Routes = append(p.Routes, Command{
				Name: "netsh",
				Args: []string{"interface", "ipv4", "add", "route", "prefix=" + gw + "/32",
					"interface=" + name, "nexthop=0.0.0.0", "metric=1", "store=active"},
			})
		}
	}
	return p, nil
}

// ReconfigureCommand is the netsh command that replaces the adapter address
// after a reconnect resumed the session with a different lease.
func (p WindowsPlan) ReconfigureCommand(ipv4CIDR string) (Command, error) {
	addr, prefix, err := splitIPv4CIDR(ipv4CIDR)
	if err != nil {
		return Command{}, err
	}
	mask, err := IPv4MaskString(prefix)
	if err != nil {
		return Command{}, err
	}
	return Command{
		Name: "netsh",
		Args: []string{"interface", "ipv4", "set", "address",
			"name=" + p.AdapterName, "source=static", "address=" + addr, "mask=" + mask, "gateway=none", "store=active"},
	}, nil
}

// windowsIPv6BlockRule is the name of the Windows Firewall outbound rule that
// blocks IPv6 while the tunnel carries only IPv4 (H9).
const windowsIPv6BlockRule = "UPN-Block-IPv6"

// windowsNRPTComment tags the NRPT rule that sends every DNS query to the
// tunnel resolvers (H10).
const windowsNRPTComment = "UPN tunnel DNS"

// windowsIPv6BlockCommand blocks all outbound IPv6 traffic. A previous rule
// with the same name (a crashed daemon) is replaced first. Windows Firewall
// does not filter loopback traffic, so local IPv6 still works.
func windowsIPv6BlockCommand() Command {
	return Command{Name: "powershell", Args: []string{"-NoProfile", "-NonInteractive", "-Command",
		"Remove-NetFirewallRule -DisplayName '" + windowsIPv6BlockRule + "' -ErrorAction SilentlyContinue; " +
			"New-NetFirewallRule -DisplayName '" + windowsIPv6BlockRule + "' -Direction Outbound -Action Block -Protocol Any -RemoteAddress ::/0 -Profile Any -ErrorAction Stop | Out-Null"}}
}

func windowsIPv6UnblockCommand() Command {
	return Command{Name: "powershell", Args: []string{"-NoProfile", "-NonInteractive", "-Command",
		"Remove-NetFirewallRule -DisplayName '" + windowsIPv6BlockRule + "' -ErrorAction SilentlyContinue"}}
}

// windowsNRPTAddCommand adds a Name Resolution Policy Table rule for the
// root namespace ("." matches every name) pointing at the tunnel resolvers.
// NRPT rules win over the DNS servers of every interface, which is what stops
// queries from going to the ISP resolver on another adapter (H10). The
// command drops a stale rule with the same comment first.
func windowsNRPTAddCommand(dns []string) (Command, bool) {
	servers := IPv4Hosts(dns)
	if len(servers) == 0 {
		return Command{}, false
	}
	for i, d := range servers {
		servers[i] = "'" + d + "'"
	}
	return Command{Name: "powershell", Args: []string{"-NoProfile", "-NonInteractive", "-Command",
		"Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq '" + windowsNRPTComment + "' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; " +
			"Add-DnsClientNrptRule -Namespace '.' -NameServers " + strings.Join(servers, ",") +
			" -Comment '" + windowsNRPTComment + "' -ErrorAction Stop | Out-Null"}}, true
}

func windowsNRPTRemoveCommand() Command {
	return Command{Name: "powershell", Args: []string{"-NoProfile", "-NonInteractive", "-Command",
		"Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq '" + windowsNRPTComment + "' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue"}}
}

// IPv4Hosts returns the IPv4 addresses in ips, in order, without duplicates.
// IPv6 endpoints and garbage are dropped.
func IPv4Hosts(ips []string) []string {
	seen := make(map[string]bool, len(ips))
	var out []string
	for _, s := range ips {
		ip := net.ParseIP(strings.TrimSpace(s))
		if ip == nil || ip.To4() == nil {
			continue
		}
		h := ip.To4().String()
		if seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out
}

// windowsDefaultRouteScript returns the PowerShell script that prints
// "nextHop|ifIndex" of the best IPv4 default route that does not belong to
// the tunnel adapter. On-link defaults (NextHop 0.0.0.0, normal for PPPoE and
// mobile broadband) are accepted: the server bypass route is then installed
// on-link through the same interface (H12).
func windowsDefaultRouteScript(adapterName string) string {
	return fmt.Sprintf(`$r = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | `+
		`Where-Object { $_.InterfaceAlias -ne '%s' } | `+
		`Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1; `+
		`if ($r) { Write-Output ($r.NextHop + '|' + $r.ifIndex) }`, strings.ReplaceAll(adapterName, "'", "''"))
}

// parseWindowsDefaultRouteOutput parses the single "nextHop|ifIndex" line of
// windowsDefaultRouteScript. nextHop may be 0.0.0.0 (on-link default).
func parseWindowsDefaultRouteOutput(out string) (nextHop string, ifIndex int, ok bool) {
	out = strings.ReplaceAll(out, "\r\n", "\n")
	line := strings.TrimSpace(strings.Split(out, "\n")[0])
	parts := strings.Split(line, "|")
	if len(parts) != 2 {
		return "", 0, false
	}
	ip := net.ParseIP(strings.TrimSpace(parts[0]))
	if ip == nil || ip.To4() == nil {
		return "", 0, false
	}
	idx, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil || idx <= 0 {
		return "", 0, false
	}
	return ip.To4().String(), idx, true
}

// BypassRouteAdd builds the host route that keeps traffic to one server
// endpoint IP on the physical default route (nextHop/ifIndex discovered from
// the pre-existing 0.0.0.0/0 route).
func BypassRouteAdd(ip, nextHop string, ifIndex int) Command {
	return Command{
		Name: "route.exe",
		Args: []string{"ADD", ip, "MASK", "255.255.255.255", nextHop, "IF", fmt.Sprintf("%d", ifIndex), "METRIC", "1"},
	}
}

// BypassRouteDelete removes a host route added by BypassRouteAdd.
func BypassRouteDelete(ip string) Command {
	return Command{
		Name: "route.exe",
		Args: []string{"DELETE", ip, "MASK", "255.255.255.255"},
	}
}

// DefaultAdapterNameWindows is the Wintun adapter name on Windows.
const DefaultAdapterNameWindows = "UPN"

// DefaultAdapterNameLinux is the TUN interface name on Linux.
const DefaultAdapterNameLinux = "upn0"
