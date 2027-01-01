//go:build linux

package tunnel

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

func checkPrivileged() bool { return os.Geteuid() == 0 }

// privilegeHint tells the user what to do about missing root rights.
func privilegeHint() string { return "run upnd as root (sudo)" }

// driverMissingError is ErrDriverMissing on Linux: the kernel exposes
// /dev/net/tun and there is no DLL to search for.
func driverMissingError() error { return ErrDriverMissing }

func checkDriverAvailable() bool {
	_, err := os.Stat("/dev/net/tun")
	return err == nil
}

func defaultAdapterName() string { return DefaultAdapterNameLinux }

// ipPath locates the iproute2 binary. upnd runs with a minimal PATH under
// systemd, so the usual absolute locations are tried as well.
func ipPath() (string, error) {
	if p, err := exec.LookPath("ip"); err == nil {
		return p, nil
	}
	for _, c := range []string{"/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"} {
		if _, err := os.Stat(c); err == nil {
			return c, nil
		}
	}
	return "", fmt.Errorf("iproute2 'ip' binary not found")
}

// runIP runs iproute2 with a fixed C locale so error messages are stable
// (blockIPv6 matches "Address family not supported").
func runIP(args ...string) error {
	bin, err := ipPath()
	if err != nil {
		return err
	}
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ip %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return nil
}

// parseIPRouteDefault parses the output of "ip -4 route show default" and
// returns the gateway ("" for an on-link default, which PPPoE and mobile
// broadband links use) and the device of the first usable default route. The
// tunnel adapter itself and loopback are skipped.
func parseIPRouteDefault(out, skipIface string) (gw, dev string, ok bool) {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "default" {
			continue
		}
		var g, d string
		for i := 0; i+1 < len(f); i++ {
			switch f[i] {
			case "via":
				g = f[i+1]
			case "dev":
				d = f[i+1]
			}
		}
		if d == "" || d == "lo" || d == skipIface {
			continue
		}
		return g, d, true
	}
	return "", "", false
}

// parseProcNetRoute parses /proc/net/route and returns the gateway ("" for an
// on-link route) and device of the lowest-metric IPv4 default route, skipping
// skipIface and loopback.
//
// Columns: Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window
// IRTT. Destination and Mask are zero for a default route, Flags is
// hexadecimal (RTF_UP=0x1, RTF_GATEWAY=0x2) and Metric is decimal. The old
// fallback compared the Mask column with the flag value 3, so it never
// matched an on-link default and threw away the device the "ip" output had
// already found (H12).
func parseProcNetRoute(data, skipIface string) (gw, dev string, ok bool) {
	bestMetric := -1
	for i, line := range strings.Split(data, "\n") {
		if i == 0 {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 8 {
			continue
		}
		iface, dest, gwHex, flagsHex, metricField, mask := f[0], f[1], f[2], f[3], f[6], f[7]
		if dest != "00000000" || mask != "00000000" {
			continue
		}
		if iface == "lo" || iface == skipIface {
			continue
		}
		flags, err := strconv.ParseUint(flagsHex, 16, 32)
		if err != nil || flags&0x1 == 0 { // RTF_UP
			continue
		}
		metric, err := strconv.Atoi(metricField)
		if err != nil {
			metric = 0
		}
		g := ""
		if flags&0x2 != 0 { // RTF_GATEWAY: via a next hop; without it on-link
			v, err := strconv.ParseUint(gwHex, 16, 32)
			if err != nil {
				continue
			}
			// The kernel prints the address in host byte order (little endian).
			b := [4]byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)}
			if ip := net.IP(b[:]).String(); ip != "0.0.0.0" {
				g = ip
			}
		}
		if bestMetric < 0 || metric < bestMetric {
			bestMetric, gw, dev, ok = metric, g, iface, true
		}
	}
	return gw, dev, ok
}

// ipDefaultRoute returns the gateway ("" for an on-link default) and device of
// the physical IPv4 default route, skipping skipIface and loopback. It asks
// iproute2 first and falls back to /proc/net/route when the command output has
// no usable line (minimal environments without iproute2).
func ipDefaultRoute(skipIface string) (gw, dev string, ok bool) {
	if bin, err := ipPath(); err == nil {
		if out, err := exec.Command(bin, "-4", "route", "show", "default").Output(); err == nil {
			if gw, dev, ok := parseIPRouteDefault(string(out), skipIface); ok {
				return gw, dev, true
			}
		}
	}
	raw, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return "", "", false
	}
	return parseProcNetRoute(string(raw), skipIface)
}

// PhysicalDefaultRoute returns the gateway ("" for an on-link default) and the
// device of the host's IPv4 default route, skipping excludeAdapter and
// loopback: the physical uplink. Desync mode uses it to bind its upstream
// sockets to the uplink with SO_BINDTODEVICE, so they do not loop back into
// the TUN adapter that now carries the default route.
func PhysicalDefaultRoute(excludeAdapter string) (gateway, device string, ok bool) {
	return ipDefaultRoute(excludeAdapter)
}

// bypassRouteArgs returns the iproute2 arguments of the host route that keeps
// one server endpoint on the physical uplink (gw "" means on-link).
func bypassRouteArgs(ip, gw, dev string) []string {
	args := []string{"route", "replace", ip + "/32"}
	if gw != "" {
		args = append(args, "via", gw)
	}
	return append(args, "dev", dev)
}

// tunnelRouteHalves are the two /1 routes that take over the IPv4 default
// without replacing it: they are more specific than 0.0.0.0/0, so every
// destination uses the tunnel, while the host's own default route (and its
// metric, gateway and device) stays in the table untouched. Closing the
// adapter removes them with the interface, so a crash or a disconnect never
// leaves the machine without a default route (H11).
var tunnelRouteHalves = []string{"0.0.0.0/1", "128.0.0.0/1"}

// ipv6BlockHalves are the two /1 unreachable routes that black-hole IPv6
// while the tunnel is up (H9).
var ipv6BlockHalves = []string{"::/1", "8000::/1"}

// disableIPv6OnLink writes disable_ipv6=1 for the tunnel adapter (best
// effort). The adapter carries IPv4 only; without this the kernel would assign
// an IPv6 link-local address to it at the default MTU of 1280 (the IPv6
// minimum link MTU) and accept router advertisements on it.
func disableIPv6OnLink(name string) {
	p := "/proc/sys/net/ipv6/conf/" + name + "/disable_ipv6"
	if raw, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(raw)) == "1" {
		return
	}
	_ = os.WriteFile(p, []byte("1\n"), 0o644)
}

// blockIPv6 black-holes IPv6 while the tunnel is connected: the tunnel
// carries IPv4 only, and a dual-stack host would otherwise send IPv6 straight
// out of the physical interface with the user's real address. Unreachable
// routes make applications fail over to IPv4 immediately. A kernel without
// IPv6 support is not an error.
func blockIPv6() error {
	for _, half := range ipv6BlockHalves {
		if err := runIP("-6", "route", "replace", "unreachable", half, "metric", "1"); err != nil {
			if strings.Contains(err.Error(), "Address family not supported") {
				return nil
			}
			return err
		}
	}
	return nil
}

func unblockIPv6() {
	for _, half := range ipv6BlockHalves {
		_ = runIP("-6", "route", "del", "unreachable", half)
	}
}

type bypassRoute struct {
	ip, gw, dev string
}

type linuxDevice struct {
	name         string
	f            *os.File
	defaultRoute bool
	hostOnly     bool // address installed as /32 (DefaultRoute == false)
	appliedCIDR  string
	prefix       int
	mtu          uint16
	gateway      string
	bypass       []bypassRoute
	dns          *systemDNS
	v6Blocked    bool
	mu           sync.Mutex
	closed       bool
	closeOnce    sync.Once
	closeErr     error
}

func (d *linuxDevice) Name() string { return d.name }

// Read returns one raw IPv4 packet from the adapter.
func (d *linuxDevice) Read(p []byte) (int, error) {
	n, err := d.f.Read(p)
	if err != nil {
		if d.isClosed() {
			return 0, errClosed
		}
		return n, err
	}
	return n, nil
}

// Write injects one raw IPv4 packet into the adapter.
func (d *linuxDevice) Write(p []byte) (int, error) {
	if d.isClosed() {
		return 0, errClosed
	}
	n, err := d.f.Write(p)
	if err != nil && d.isClosed() {
		return 0, errClosed
	}
	return n, err
}

func (d *linuxDevice) isClosed() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.closed
}

// appliedPrefix is the prefix length actually put on the interface: the
// tunnel prefix in default-route mode, /32 in host-only (lab) mode so the
// subnet route is not added.
func appliedPrefix(prefix int, defaultRoute bool) int {
	if defaultRoute {
		return prefix
	}
	return 32
}

func (d *linuxDevice) Reconfigure(ipv4CIDR string) error {
	ip, prefix, err := ParseIPv4CIDR(ipv4CIDR)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errClosed
	}
	newPrefix := appliedPrefix(prefix, d.defaultRoute)
	oldIP, _, _ := splitIPv4CIDR(d.appliedCIDR)
	if oldIP != "" && oldIP != ip.String() {
		_ = runIP("addr", "del", fmt.Sprintf("%s/%d", oldIP, d.prefix), "dev", d.name)
	}
	if err := runIP("addr", "replace", fmt.Sprintf("%s/%d", ip.String(), newPrefix), "dev", d.name); err != nil {
		return fmt.Errorf("%w: %v", ErrInitFailed, err)
	}
	d.appliedCIDR = ipv4CIDR
	d.prefix = newPrefix
	return nil
}

// RefreshBypass reinstalls the server endpoint host routes for the current
// physical default route. The controller calls it before every reconnect
// attempt: after a network change (Wi-Fi to Ethernet, a hotspot, PPPoE) the
// bypass routes still point at the old gateway and the new session could not
// reach the server (M16).
func (d *linuxDevice) RefreshBypass(ips []string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errClosed
	}
	if !d.defaultRoute {
		return nil
	}
	v4 := IPv4Hosts(ips)
	if len(v4) == 0 {
		return nil
	}
	gw, dev, ok := ipDefaultRoute(d.name)
	if !ok {
		return fmt.Errorf("no IPv4 default route to reach the server endpoints %v", v4)
	}
	for _, b := range d.bypass {
		args := []string{"route", "del", b.ip + "/32"}
		if b.gw != "" {
			args = append(args, "via", b.gw)
		}
		args = append(args, "dev", b.dev)
		_ = runIP(args...)
	}
	var next []bypassRoute
	for _, ip := range v4 {
		if err := runIP(bypassRouteArgs(ip, gw, dev)...); err != nil {
			return err
		}
		next = append(next, bypassRoute{ip: ip, gw: gw, dev: dev})
	}
	d.bypass = next
	return nil
}

func (d *linuxDevice) Close() error {
	d.closeOnce.Do(func() {
		d.mu.Lock()
		d.closed = true
		d.mu.Unlock()
		// Routes that point at this device vanish with the interface; the
		// catch-all /1 halves, the IPv6 block and the bypass host routes are
		// removed explicitly first so a half-closed state is never left
		// behind. The host's own default route was never touched (H11).
		if d.defaultRoute {
			for _, half := range tunnelRouteHalves {
				_ = runIP("route", "del", half, "dev", d.name)
			}
		}
		if d.v6Blocked {
			unblockIPv6()
		}
		for _, b := range d.bypass {
			args := []string{"route", "del", b.ip + "/32"}
			if b.gw != "" {
				args = append(args, "via", b.gw)
			}
			args = append(args, "dev", b.dev)
			_ = runIP(args...)
		}
		if d.dns != nil {
			d.dns.restore()
		}
		if !d.defaultRoute && d.gateway != "" {
			_ = runIP("route", "del", d.gateway+"/32", "dev", d.name)
		}
		if err := d.f.Close(); err != nil {
			d.closeErr = err
		}
	})
	return d.closeErr
}

// platformActivate creates a TUN interface and configures it with iproute2.
func platformActivate(cfg Config) (Device, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		if os.IsPermission(err) {
			return nil, ErrPermissionDenied
		}
		if os.IsNotExist(err) {
			return nil, ErrDriverMissing
		}
		return nil, fmt.Errorf("%w: open /dev/net/tun: %v", ErrInitFailed, err)
	}
	name := cfg.AdapterName
	if name == "" {
		name = DefaultAdapterNameLinux
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: %v", ErrInitFailed, err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		if err == unix.EPERM || err == unix.EACCES {
			return nil, ErrPermissionDenied
		}
		return nil, fmt.Errorf("%w: TUNSETIFF: %v", ErrInitFailed, err)
	}
	// The kernel may have picked a different name when the requested one was
	// taken (e.g. upn0 -> upn1): always use what TUNSETIFF returned.
	name = ifr.Name()
	// Non-blocking + runtime poller: Read blocks in the netpoller and is
	// interrupted by Close.
	f := os.NewFile(uintptr(fd), "/dev/net/tun:"+name)

	ip, prefix, err := ParseIPv4CIDR(cfg.IPv4CIDR)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %v", ErrInitFailed, err)
	}
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = 1280
	}
	gw := cfg.Gateway
	if gw == "" {
		gw = gatewayFor(cfg.IPv4CIDR)
	}
	d := &linuxDevice{
		name:         name,
		f:            f,
		defaultRoute: cfg.DefaultRoute,
		hostOnly:     !cfg.DefaultRoute,
		prefix:       appliedPrefix(prefix, cfg.DefaultRoute),
		mtu:          mtu,
		gateway:      gw,
	}
	fail := func(step string, err error) (Device, error) {
		_ = d.Close()
		return nil, fmt.Errorf("%w: %s: %v", ErrInitFailed, step, err)
	}

	// The adapter carries IPv4 only. At the default MTU of 1280 (the IPv6
	// minimum link MTU) the kernel would otherwise assign an IPv6 link-local
	// address to the adapter when it comes up, so turn IPv6 off on it first.
	// Best effort: kernels built without IPv6 have no such sysctl path.
	disableIPv6OnLink(name)
	if err := runIP("addr", "replace", fmt.Sprintf("%s/%d", ip.String(), d.prefix), "dev", name); err != nil {
		return fail("address", err)
	}
	d.appliedCIDR = fmt.Sprintf("%s/%d", ip.String(), prefix)
	if err := runIP("link", "set", "dev", name, "mtu", fmt.Sprintf("%d", mtu)); err != nil {
		return fail("mtu", err)
	}
	if err := runIP("link", "set", "dev", name, "up"); err != nil {
		return fail("link up", err)
	}

	if cfg.DefaultRoute {
		// Bypass host routes first so the server endpoint stays reachable via
		// the physical uplink while the catch-all routes point at the tunnel.
		// A missing uplink or a failed bypass route aborts activation: without
		// the bypass the tunnel's own UDP would be routed into the tunnel and
		// the connection would die (H12).
		v4 := IPv4Hosts(cfg.BypassIPs)
		physGW, physDev, ok := "", "", false
		if len(v4) > 0 {
			physGW, physDev, ok = ipDefaultRoute(name)
			if !ok {
				return fail("bypass route", fmt.Errorf("no IPv4 default route found to reach the server endpoints %v", v4))
			}
		}
		for _, bip := range v4 {
			if err := runIP(bypassRouteArgs(bip, physGW, physDev)...); err != nil {
				return fail("bypass route "+bip, err)
			}
			d.bypass = append(d.bypass, bypassRoute{ip: bip, gw: physGW, dev: physDev})
		}
		// DNS (H10): point the system resolver at the tunnel resolvers.
		st, err := applySystemDNS(cfg.DNS, name)
		if err != nil {
			return fail("dns", err)
		}
		d.dns = st
		// IPv6 (H9): black-hole IPv6 while the tunnel carries IPv4 only.
		if err := blockIPv6(); err != nil {
			return fail("ipv6 block", err)
		}
		d.v6Blocked = true
		// Catch-all as two /1 halves (H11): more specific than the physical
		// default route, which stays in place.
		for _, half := range tunnelRouteHalves {
			if err := runIP("route", "replace", half, "dev", name); err != nil {
				return fail("tunnel route "+half, err)
			}
		}
	} else if gw != "" {
		// Host-only mode (lab/tests): route the tunnel gateway itself through
		// the adapter, nothing else.
		if err := runIP("route", "replace", gw+"/32", "dev", name); err != nil {
			return fail("gateway route", err)
		}
	}
	return d, nil
}

var _ Device = (*linuxDevice)(nil)
var _ BypassRefresher = (*linuxDevice)(nil)
var _ io.ReadWriteCloser = (*linuxDevice)(nil)
