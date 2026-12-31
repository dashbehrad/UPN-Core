package tunnel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"syscall"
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
	// Step names the activation step this command belongs to ("address",
	// "route", "nrpt", ...). It is used in logs and in the error chain
	// ("tun step <name>: ...") so a failed activation says which step broke.
	Step string
}

func (c Command) String() string {
	return c.Name + " " + strings.Join(c.Args, " ")
}

// StepName is the label of the activation step, falling back to the tool name
// for commands built without one.
func (c Command) StepName() string {
	if c.Step != "" {
		return c.Step
	}
	return c.Name
}

// Step names used by the Windows plan and its errors.
const (
	stepAddress      = "address"
	stepMTU          = "mtu"
	stepIPv6Binding  = "ipv6-binding"
	stepDNS          = "dns"
	stepIPv6Block    = "ipv6-block"
	stepNRPT         = "nrpt"
	stepRoute        = "route"
	stepBypassRoute  = "bypass-route"
	stepDefaultRoute = "default-route"
	stepAdapterCheck = "adapter-check"
)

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
		Step: stepAddress,
	})
	// 2. Interface MTU (1100-1500 for the WebRTC tunnel, 1280 default).
	p.Base = append(p.Base, Command{
		Name: "netsh",
		Args: []string{"interface", "ipv4", "set", "subinterface", name, fmt.Sprintf("mtu=%d", cfg.MTU), "store=active"},
		Step: stepMTU,
	})
	// 3. The tunnel is IPv4-only: disable the IPv6 binding so Windows does not
	//    put an IPv6 default route on the adapter. Optional: if the cmdlet is
	//    unavailable the tunnel still works for IPv4.
	p.Base = append(p.Base, Command{
		Name: "powershell",
		Args: []string{"-NoProfile", "-NonInteractive", "-Command",
			fmt.Sprintf("Disable-NetAdapterBinding -Name '%s' -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue", name)},
		Optional: true,
		Step:     stepIPv6Binding,
	})
	// 4. DNS resolvers on the adapter (tunnel DNS).
	if len(cfg.DNS) > 0 && cfg.DNS[0] != "" {
		p.Base = append(p.Base, Command{
			Name: "netsh",
			Args: []string{"interface", "ipv4", "set", "dnsservers", "name=" + name,
				"source=static", "address=" + cfg.DNS[0], "register=none", "validate=no"},
			Step: stepDNS,
		})
		for i, d := range cfg.DNS[1:] {
			if d == "" {
				continue
			}
			p.Base = append(p.Base, Command{
				Name: "netsh",
				Args: []string{"interface", "ipv4", "add", "dnsservers", "name=" + name,
					"address=" + d, fmt.Sprintf("index=%d", i+2), "validate=no"},
				Step: stepDNS,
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
				Step: stepRoute,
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
				Step: stepRoute,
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
		Step: stepAddress,
	}, nil
}

// windowsIPv6BlockRule is the name of the Windows Firewall outbound rule that
// blocks IPv6 while the tunnel carries only IPv4 (H9).
const windowsIPv6BlockRule = "UPN-Block-IPv6"

// windowsNRPTComment tags the NRPT rule that sends every DNS query to the
// tunnel resolvers (H10).
const windowsNRPTComment = "UPN tunnel DNS"

// windowsIPv6BlockPrefix is the remote address the IPv6 block rule matches:
// all IPv6 global unicast space (the IPv6 internet). Windows Firewall
// rejects "::/0" for -RemoteAddress with "One or more of the address
// prefixes is invalid" (it covers unspecified/loopback space), so the rule
// names the globally routable prefix instead. Link-local, loopback and
// unique-local (fc00::/7) addresses are not routed to the internet and stay
// usable on the LAN; Windows Firewall does not filter loopback traffic.
const windowsIPv6BlockPrefix = "2000::/3"

// windowsIPv6BlockCommand blocks all outbound IPv6 internet traffic. A
// previous rule with the same name (a crashed daemon) is replaced first.
func windowsIPv6BlockCommand() Command {
	return Command{Name: "powershell", Args: []string{"-NoProfile", "-NonInteractive", "-Command",
		"Remove-NetFirewallRule -DisplayName '" + windowsIPv6BlockRule + "' -ErrorAction SilentlyContinue; " +
			"New-NetFirewallRule -DisplayName '" + windowsIPv6BlockRule + "' -Direction Outbound -Action Block -Protocol Any -RemoteAddress '" + windowsIPv6BlockPrefix + "' -Profile Any -ErrorAction Stop | Out-Null"},
		Step: stepIPv6Block}
}

func windowsIPv6UnblockCommand() Command {
	return Command{Name: "powershell", Args: []string{"-NoProfile", "-NonInteractive", "-Command",
		"Remove-NetFirewallRule -DisplayName '" + windowsIPv6BlockRule + "' -ErrorAction SilentlyContinue"},
		Step: stepIPv6Block}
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
			" -Comment '" + windowsNRPTComment + "' -ErrorAction Stop | Out-Null"},
		Step: stepNRPT}, true
}

func windowsNRPTRemoveCommand() Command {
	return Command{Name: "powershell", Args: []string{"-NoProfile", "-NonInteractive", "-Command",
		"Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq '" + windowsNRPTComment + "' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue"},
		Step: stepNRPT}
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
		Step: stepBypassRoute,
	}
}

// BypassRouteDelete removes a host route added by BypassRouteAdd.
func BypassRouteDelete(ip string) Command {
	return Command{
		Name: "route.exe",
		Args: []string{"DELETE", ip, "MASK", "255.255.255.255"},
		Step: stepBypassRoute,
	}
}

// AdapterListCommand lists every interface Windows knows ("netsh interface
// show interface"). It is used right after WintunCreateAdapter to wait until
// the driver has registered the adapter, and its output is logged.
func AdapterListCommand() Command {
	return Command{
		Name: "netsh",
		Args: []string{"interface", "show", "interface"},
		Step: stepAdapterCheck,
	}
}

// AdapterConfigCommand prints the adapter's address, gateway, DNS and MTU. It
// is only used for the activation log, never as a mandatory step.
func AdapterConfigCommand(name string) Command {
	return Command{
		Name: "netsh",
		Args: []string{"interface", "ipv4", "show", "config", name},
		Step: stepAdapterCheck,
	}
}

// adapterListedInNetshOutput reports whether "netsh interface show interface"
// lists an interface with the given name. Each row ends with the interface
// name, e.g. "Enabled  Connected  Dedicated  UPN".
func adapterListedInNetshOutput(out, name string) bool {
	out = strings.ReplaceAll(out, "\r\n", "\n")
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && strings.EqualFold(fields[len(fields)-1], name) {
			return true
		}
	}
	return false
}

// windowsToolPath returns the absolute path of one of the external tools the
// Windows plan runs, resolved under the Windows directory. upnd is started
// hidden by the desktop app and may inherit a minimal PATH, so the plan never
// relies on PATH lookup. systemRoot is %SystemRoot% ("" falls back to
// C:\Windows). The second result is false for names that are not built in.
func windowsToolPath(name, systemRoot string) (string, bool) {
	root := strings.TrimRight(strings.TrimSpace(systemRoot), `\/`)
	if root == "" {
		root = `C:\Windows`
	}
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "netsh", "netsh.exe":
		return root + `\System32\netsh.exe`, true
	case "route", "route.exe":
		return root + `\System32\route.exe`, true
	case "powershell", "powershell.exe":
		return root + `\System32\WindowsPowerShell\v1.0\powershell.exe`, true
	}
	return "", false
}

// commandError describes a failed Windows plan command: which step failed,
// the process error, the captured output and an actionable hint. Its Error()
// is the concise single-line chain ("tun step <name>: ...") that ends up in
// the controller's fallback reason and in upnd.log.
type commandError struct {
	Cmd    Command
	Output string
	Err    error
}

func (e *commandError) Error() string {
	detail := "unknown error"
	if e.Err != nil {
		detail = e.Err.Error()
	}
	// Output is usually the command's stderr; when the command could not be
	// started at all it already is the error text, so it is not repeated.
	if e.Output != "" && e.Output != detail {
		detail += ": " + e.Output
	}
	if hint := windowsErrorHint(e.Cmd.StepName(), e.Output, detail); hint != "" {
		detail += " (hint: " + hint + ")"
	}
	return fmt.Sprintf("tun step %s: %s failed: %s", e.Cmd.StepName(), e.Cmd.Name, detail)
}

func (e *commandError) Unwrap() error { return e.Err }

// sanitizeCommandOutput flattens command output to a single line for logs and
// errors: newlines and tabs become spaces, runs of spaces collapse, and the
// result is cut at max characters ("..." marks a cut).
func sanitizeCommandOutput(out string, max int) string {
	// netsh/PowerShell on a non-English Windows writes the console codepage,
	// which is not valid UTF-8: replace the invalid bytes so the message stays
	// printable in the log and in the JSON status shown by the desktop app.
	fields := strings.Fields(strings.ReplaceAll(strings.ToValidUTF8(out, "?"), "\x00", " "))
	s := strings.Join(fields, " ")
	if max <= 0 || len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	return s[:max-3] + "..."
}

// isTransientCommandFailure reports whether a failed netsh/PowerShell step is
// likely caused by the freshly created Wintun adapter not being registered
// yet (or by a transient service hiccup), so retrying it makes sense. Access
// denied, missing cmdlets and syntax errors are permanent and are not retried.
func isTransientCommandFailure(output string) bool {
	text := strings.ToLower(output)
	if strings.TrimSpace(text) == "" {
		// No diagnostics at all: usually a process that died before writing
		// anything (antivirus, PowerShell still starting). One retry is cheap.
		return true
	}
	for _, s := range []string{
		"no more data is available",
		"the system cannot find the file specified",
		"the filename, directory name, or volume label syntax is incorrect",
		"element not found",
		"0x80070490",
		"0x80070002",
		"the device is not ready",
		"the rpc server is unavailable",
		"0x800706ba",
		"the dependency service or group failed to start",
		"0x8007042c",
		"the service cannot be started",
		"cannot find",
		"not found",
		"does not exist",
		"no msft_netadapter",
		"no msft_netadapterbindingelement",
		"insufficient system resources",
		"the system cannot find the path specified",
	} {
		if strings.Contains(text, s) {
			return true
		}
	}
	return false
}

// windowsErrorHint maps the common Windows failures of a plan step to one
// short, actionable hint. It returns "" when nothing specific is known.
func windowsErrorHint(step, output, errText string) string {
	text := strings.ToLower(output + " " + errText)
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(text, s) {
				return true
			}
		}
		return false
	}
	switch {
	case has("requires elevation", "access is denied", "0x80070005", "(error 5)", "error 5,", "error=5"):
		return "upnd is not running as administrator: run upnd as administrator (accept the UAC prompt)"
	case has("not recognized as the name of a cmdlet", "not recognized as an internal or external command", "is not recognized"):
		if has("netfirewall", "firewall") {
			return "the Windows Firewall PowerShell module is missing: enable Windows PowerShell 5.1 and start the Windows Firewall service (MpsSvc)"
		}
		if has("dnsc", "nrpt") {
			return "the Windows DNS Client PowerShell module is missing: enable Windows PowerShell 5.1 and start the DNS Client service (Dnscache)"
		}
		return "a required Windows PowerShell cmdlet is missing: enable Windows PowerShell 5.1"
	case has("windows firewall service", "mpsvc"):
		return "the Windows Firewall service (MpsSvc) is not running"
	case has("dnscache", "dns client service"):
		return "the DNS Client service (Dnscache) is not running"
	case has("powershell.exe not found", "windows powershell 5.1"):
		return "Windows PowerShell 5.1 is required for TUN mode (firewall, DNS and default-route steps)"
	case isAdapterStep(step) && has("the filename, directory name, or volume label syntax is incorrect",
		"no more data is available", "element not found", "0x80070490",
		"the system cannot find the file specified", "0x80070002",
		"is not found", "not found", "does not exist", "no such interface", "the interface"):
		return "the UPN adapter is not ready yet: check that Windows lists it (Get-NetAdapter -Name UPN)"
	}
	return ""
}

// isAdapterStep reports whether a step configures the Wintun adapter itself
// (as opposed to firewall, DNS policy or route-table steps).
func isAdapterStep(step string) bool {
	switch step {
	case stepAddress, stepMTU, stepDNS, stepIPv6Binding, stepRoute, stepAdapterCheck:
		return true
	}
	return false
}

// windowsErrorCodeHint maps a Win32 error code returned by a Wintun call to a
// short hint, or "" when the code has no specific advice. The error is
// usually a syscall.Errno.
func windowsErrorCodeHint(err error) string {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return ""
	}
	switch uintptr(errno) {
	case 5:
		return " (hint: access denied: run upnd as administrator)"
	case 32:
		return " (hint: the adapter is in use by another process)"
	case 87:
		return " (hint: invalid parameter: wintun.dll may not match this Windows version)"
	case 577:
		return " (hint: the wintun driver is blocked by Windows: check the driver signature and security software)"
	case 1058:
		return " (hint: the driver service required by Wintun is disabled)"
	case 1275:
		return " (hint: a previous wintun driver instance is still unloading: retry)"
	}
	return ""
}

// DefaultAdapterNameWindows is the Wintun adapter name on Windows.
const DefaultAdapterNameWindows = "UPN"

// DefaultAdapterNameLinux is the TUN interface name on Linux.
const DefaultAdapterNameLinux = "upn0"
