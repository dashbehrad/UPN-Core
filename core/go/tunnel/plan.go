package tunnel

import (
	"encoding/binary"
	"fmt"
	"net"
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
	// off, DNS.
	Base []Command
	// Routes installs the catch-all halves (0.0.0.0/1 and 128.0.0.0/1) when
	// DefaultRoute is set, or a host route to the gateway otherwise.
	Routes []Command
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
	// 2. Interface MTU (1100-1150 for the WebRTC tunnel).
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
