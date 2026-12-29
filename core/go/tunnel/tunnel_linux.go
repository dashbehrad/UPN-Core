//go:build linux

package tunnel

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

func checkPrivileged() bool { return os.Geteuid() == 0 }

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

func runIP(args ...string) error {
	bin, err := ipPath()
	if err != nil {
		return err
	}
	cmd := exec.Command(bin, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ip %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return nil
}

// ipDefaultRoute returns the gateway and device of the existing IPv4 default
// route (the physical uplink). Empty strings when there is none.
func ipDefaultRoute() (gw, dev string) {
	bin, err := ipPath()
	if err != nil {
		return "", ""
	}
	out, err := exec.Command(bin, "-4", "route", "show", "default").Output()
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(string(out), "\n") {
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
		if d == "" || d == "lo" {
			continue
		}
		return g, d
	}
	return "", ""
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

func (d *linuxDevice) Close() error {
	d.closeOnce.Do(func() {
		d.mu.Lock()
		d.closed = true
		d.mu.Unlock()
		// Routes that point at this device vanish with the interface; the
		// default route we replaced and the bypass host routes are removed
		// explicitly first so a half-closed state is never left behind.
		if d.defaultRoute {
			_ = runIP("route", "del", "default", "dev", d.name)
		}
		for _, b := range d.bypass {
			args := []string{"route", "del", b.ip + "/32"}
			if b.gw != "" {
				args = append(args, "via", b.gw)
			}
			args = append(args, "dev", b.dev)
			_ = runIP(args...)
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
		// the physical uplink while the default route points at the tunnel.
		physGW, physDev := ipDefaultRoute()
		if physGW == "" {
			physGW, physDev = ipDefaultRouteFromTable()
		}
		for _, bip := range cfg.BypassIPs {
			bip = strings.TrimSpace(bip)
			if net.ParseIP(bip) == nil || net.ParseIP(bip).To4() == nil {
				continue
			}
			if physDev == "" {
				continue
			}
			args := []string{"route", "replace", bip + "/32"}
			if physGW != "" {
				args = append(args, "via", physGW)
			}
			args = append(args, "dev", physDev)
			if err := runIP(args...); err != nil {
				// Not fatal: the bypass only matters when the server is
				// reached over the same uplink the default route used.
				d.bypass = append(d.bypass, bypassRoute{ip: bip, gw: physGW, dev: physDev})
				continue
			}
			d.bypass = append(d.bypass, bypassRoute{ip: bip, gw: physGW, dev: physDev})
		}
		if err := runIP("route", "replace", "default", "dev", name); err != nil {
			return fail("default route", err)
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

// ipDefaultRouteFromTable is a fallback for hosts whose default route has no
// "via" (point-to-point uplinks such as cloud DHCP networks): it reads
// /proc/net/route.
func ipDefaultRouteFromTable() (gw, dev string) {
	raw, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return "", ""
	}
	for i, line := range strings.Split(string(raw), "\n") {
		if i == 0 {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		if f[1] == "00000000" && f[7] == "00000003" {
			var g [4]byte
			var v uint32
			if _, err := fmt.Sscanf(f[2], "%X", &v); err != nil {
				continue
			}
			g[0] = byte(v)
			g[1] = byte(v >> 8)
			g[2] = byte(v >> 16)
			g[3] = byte(v >> 24)
			gwStr := net.IP(g[:]).String()
			if gwStr == "0.0.0.0" {
				gwStr = ""
			}
			return gwStr, f[0]
		}
	}
	return "", ""
}

var _ Device = (*linuxDevice)(nil)
var _ io.ReadWriteCloser = (*linuxDevice)(nil)
