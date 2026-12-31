// Package tunnel owns the OS TUN adapter used by TUN mode (plan §9.2, M4).
//
// One Manager exists per controller. Activate creates the adapter for a
// Config (lease address, MTU, DNS, routes) and returns a Device: an
// io.ReadWriteCloser whose Read returns one raw IPv4 packet and whose Write
// injects one raw IPv4 packet. The controller's tun pump (see
// internal/controller/tun.go) moves those packets between the device and the
// WebRTC tun channel of the active session. Deactivate closes the device and
// removes everything Activate added (routes, DNS, adapter).
//
// Platform implementations live in tunnel_linux.go (/dev/net/tun + ip) and
// tunnel_windows.go (Wintun + netsh/route.exe). The Windows command plan is
// built by pure functions in plan.go so it is unit tested on every OS.
package tunnel

import (
	"errors"
	"fmt"
	"io"
	"sync"
)

var (
	// ErrDriverMissing means the TUN driver is not installed (wintun.dll on
	// Windows, /dev/net/tun on Linux).
	ErrDriverMissing = errors.New("wintun driver not found")
	// ErrPermissionDenied means the process cannot create a TUN adapter
	// (not elevated on Windows, not root on Linux).
	ErrPermissionDenied = errors.New("administrator or root privileges required for TUN mode")
	// ErrInitFailed wraps every other failure while creating or configuring
	// the adapter.
	ErrInitFailed = errors.New("TUN initialization failed")
	// ErrNotImplemented means this OS has no TUN implementation in this build.
	ErrNotImplemented = errors.New("TUN mode is not implemented on this platform")
	// ErrNoLease means the session did not report a usable VPN address.
	ErrNoLease = errors.New("tunnel: session has no VPN address lease")
	// errClosed is returned by Read/Write after Close.
	errClosed = errors.New("tunnel: device closed")
)

// Config is everything needed to bring up the TUN adapter for one session.
type Config struct {
	// IPv4CIDR is the leased tunnel address with the tunnel prefix length,
	// e.g. "10.88.0.3/24" (the /24 comes from the profile's vpn_addresses and
	// the host part from the server's lease).
	IPv4CIDR string
	IPv6CIDR string
	MTU      uint16
	// Gateway is the tunnel gateway (x.y.z.1): the in-tunnel probe target.
	Gateway string
	// DNS are the tunnel DNS resolvers (server gateway address).
	DNS []string
	// DefaultRoute installs the catch-all routes (0.0.0.0/0 on Linux via a
	// replaced default route, 0.0.0.0/1 + 128.0.0.0/1 on Windows). When false
	// only a host route to Gateway via the adapter is installed; that is the
	// lab/test mode that does not steal the host's default route.
	DefaultRoute bool
	// BypassIPs are the server endpoint addresses. They get a host route via
	// the pre-existing default gateway so tunnel traffic to the server never
	// re-enters the tunnel.
	BypassIPs []string
	// AdapterName overrides the platform default ("upn0" on Linux, "UPN" on
	// Windows).
	AdapterName string
}

// Device is an open TUN adapter.
type Device interface {
	io.ReadWriteCloser
	// Name is the OS adapter name ("upn0", "UPN").
	Name() string
	// Reconfigure replaces the adapter's IPv4 address (a reconnect can resume
	// the session with a different lease). Routes, MTU and DNS are kept.
	Reconfigure(ipv4CIDR string) error
}

// BypassRefresher is implemented by devices whose bypass host routes depend
// on the host's current default route. The controller calls RefreshBypass
// before every reconnect attempt so a network change (new Wi-Fi, Ethernet,
// hotspot, PPPoE) cannot leave the bypass pointing at the old gateway (M16).
type BypassRefresher interface {
	RefreshBypass(ips []string) error
}

// Status is the TUN readiness snapshot exposed through the IPC (get_mode,
// get_status) and the tun_readiness diagnostic.
type Status struct {
	Active      bool   `json:"active"`
	AdapterName string `json:"adapter_name"`
	IPv4CIDR    string `json:"ipv4_cidr"`
	IPv6CIDR    string `json:"ipv6_cidr"`
	MTU         uint16 `json:"mtu"`
	// KillSwitch is kept for the IPC schema but is always false: the tunnel
	// no longer claims a firewall kill switch (M10). Linux black-holes IPv6
	// with unreachable routes and removes the catch-all routes on close;
	// Windows removes the block rule and the routes in Cleanup. Traffic that
	// is not routed into the tunnel is not blocked by the client.
	KillSwitch      bool `json:"kill_switch"`
	DefaultRoute    bool `json:"default_route"`
	IsAdmin         bool `json:"is_admin"`
	WintunAvailable bool `json:"wintun_available"`
}

// Factory creates a Device for a Config. The platform implementation is used
// unless a test installs its own with SetFactory.
type Factory func(Config) (Device, error)

// Manager creates and tears down the single TUN adapter of a controller.
type Manager struct {
	mu           sync.Mutex
	status       Status
	factory      Factory
	simulate     bool
	dev          Device
	active       bool
	cfg          Config
	defaultRoute bool
}

func NewManager() *Manager {
	return &Manager{
		status: Status{
			AdapterName:     defaultAdapterName(),
			IsAdmin:         checkPrivileged(),
			WintunAvailable: checkDriverAvailable(),
		},
		defaultRoute: true,
	}
}

// SetFactory replaces the platform TUN implementation (tests only). A nil
// factory restores the platform one. While a factory is installed the
// manager reports the driver as available.
func (m *Manager) SetFactory(f Factory) {
	m.mu.Lock()
	m.factory = f
	m.simulate = f != nil
	m.mu.Unlock()
}

// SetDefaultRoute selects whether the controller asks Activate for catch-all
// routes. Default true.
func (m *Manager) SetDefaultRoute(v bool) {
	m.mu.Lock()
	m.defaultRoute = v
	m.mu.Unlock()
}

// DefaultRoute reports the SetDefaultRoute setting.
func (m *Manager) DefaultRoute() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.defaultRoute
}

// Status returns the current TUN state, refreshing the privilege and driver
// checks.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.status
	st.Active = m.active
	st.IsAdmin = checkPrivileged()
	if m.simulate {
		st.WintunAvailable = true
	} else {
		st.WintunAvailable = checkDriverAvailable()
	}
	if m.active && m.dev != nil {
		st.AdapterName = m.dev.Name()
	}
	return st
}

// Device returns the active device, or nil when TUN mode is not active.
func (m *Manager) Device() Device {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.active {
		return nil
	}
	return m.dev
}

// Activate creates the TUN adapter for cfg. An already active adapter is
// torn down first, so Activate is idempotent across reconnects.
func (m *Manager) Activate(cfg Config) (Device, error) {
	if cfg.MTU == 0 {
		cfg.MTU = 1280
	}
	if _, _, err := ParseIPv4CIDR(cfg.IPv4CIDR); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInitFailed, err)
	}
	if cfg.AdapterName == "" {
		cfg.AdapterName = defaultAdapterName()
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active && m.dev != nil {
		_ = m.dev.Close()
		m.dev = nil
		m.active = false
	}
	isAdmin := checkPrivileged()
	drvOK := checkDriverAvailable()
	if m.simulate {
		drvOK = true
	}
	m.status.IsAdmin = isAdmin
	m.status.WintunAvailable = drvOK
	if !isAdmin && !m.simulate {
		return nil, fmt.Errorf("%w: %s", ErrPermissionDenied, privilegeHint())
	}
	if !drvOK {
		return nil, driverMissingError()
	}
	factory := m.factory
	if factory == nil {
		factory = platformActivate
	}
	dev, err := factory(cfg)
	if err != nil {
		return nil, err
	}
	m.dev = dev
	m.active = true
	m.cfg = cfg
	m.status = Status{
		Active:          true,
		AdapterName:     dev.Name(),
		IPv4CIDR:        cfg.IPv4CIDR,
		IPv6CIDR:        cfg.IPv6CIDR,
		MTU:             cfg.MTU,
		KillSwitch:      false,
		DefaultRoute:    cfg.DefaultRoute,
		IsAdmin:         isAdmin,
		WintunAvailable: drvOK,
	}
	return dev, nil
}

// Deactivate closes the adapter and removes its routes and DNS settings. It is
// a no-op when TUN mode is not active.
func (m *Manager) Deactivate() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dev != nil {
		// Best effort during teardown; the device logs its own failures.
		_ = m.dev.Close()
	}
	m.dev = nil
	m.active = false
	m.status.Active = false
	m.status.KillSwitch = false
	m.status.DefaultRoute = false
	m.status.IPv4CIDR = ""
	m.status.IPv6CIDR = ""
	m.status.MTU = 0
}
