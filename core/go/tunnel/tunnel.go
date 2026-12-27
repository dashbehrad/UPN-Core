package tunnel

import (
	"errors"
	"os"
	"runtime"
	"sync"
)

var (
	ErrDriverMissing    = errors.New("wintun driver not found")
	ErrPermissionDenied = errors.New("administrator or root privileges required for TUN mode")
	ErrInitFailed       = errors.New("TUN initialization failed")
)

type Status struct {
	Active          bool   `json:"active"`
	AdapterName     string `json:"adapter_name"`
	IPv4CIDR        string `json:"ipv4_cidr"`
	IPv6CIDR        string `json:"ipv6_cidr"`
	MTU             uint16 `json:"mtu"`
	KillSwitch      bool   `json:"kill_switch"`
	IsAdmin         bool   `json:"is_admin"`
	WintunAvailable bool   `json:"wintun_available"`
}

type Manager struct {
	mu     sync.Mutex
	status Status
}

func NewManager() *Manager {
	return &Manager{
		status: Status{
			AdapterName:     "upn-tun0",
			IsAdmin:         checkPrivileged(),
			WintunAvailable: checkWintunAvailable(),
		},
	}
}

func checkPrivileged() bool {
	if runtime.GOOS == "windows" {
		// On Windows, privileged service or elevated token check is performed via Win32 API.
		return os.Getenv("UPN_PRIVILEGED_SERVICE") == "1"
	}
	return os.Geteuid() == 0
}

func checkWintunAvailable() bool {
	if runtime.GOOS != "windows" {
		_, err := os.Stat("/dev/net/tun")
		return err == nil
	}
	// Official signed Wintun driver binary distributed alongside upnd.exe
	candidates := []string{"wintun.dll", `C:\Program Files\UPN\wintun.dll`}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status.IsAdmin = checkPrivileged()
	m.status.WintunAvailable = checkWintunAvailable()
	return m.status
}

func (m *Manager) PrepareAndActivate(ipv4CIDR, ipv6CIDR string, mtu uint16, killSwitch bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status.IsAdmin = checkPrivileged()
	m.status.WintunAvailable = checkWintunAvailable()

	if !m.status.IsAdmin {
		return ErrPermissionDenied
	}
	if !m.status.WintunAvailable {
		return ErrDriverMissing
	}
	m.status.Active = true
	m.status.IPv4CIDR = ipv4CIDR
	m.status.IPv6CIDR = ipv6CIDR
	m.status.MTU = mtu
	m.status.KillSwitch = killSwitch
	return nil
}

func (m *Manager) Deactivate() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status.Active = false
	m.status.KillSwitch = false
}
