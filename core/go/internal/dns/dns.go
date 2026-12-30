package dns

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
)

var ErrInvalidDNSAddress = errors.New("invalid DNS IP address")

type Config struct {
	Mode        string `json:"mode"` // "auto" | "custom"
	PrimaryV4   string `json:"primary_v4"`
	SecondaryV4 string `json:"secondary_v4"`
	PrimaryV6   string `json:"primary_v6"`
	SecondaryV6 string `json:"secondary_v6"`
}

type State struct {
	Configured Config `json:"configured"`
	Effective  Config `json:"effective"`
}

type Manager struct {
	mu         sync.RWMutex
	configured Config
	effective  Config
	savedOrig  *Config
}

// DefaultPrimaryV4 is the built-in fallback resolver (Quad9) used when neither
// the profile nor the server provides one.
const DefaultPrimaryV4 = "9.9.9.9"

func NewManager() *Manager {
	def := Config{
		Mode:      "auto",
		PrimaryV4: DefaultPrimaryV4,
	}
	return &Manager{
		configured: def,
		effective:  def,
	}
}

func Validate(cfg Config) error {
	if cfg.Mode != "auto" && cfg.Mode != "custom" {
		return fmt.Errorf("%w: mode must be 'auto' or 'custom'", ErrInvalidDNSAddress)
	}
	if cfg.Mode == "auto" {
		return nil
	}
	if cfg.PrimaryV4 == "" && cfg.PrimaryV6 == "" {
		return fmt.Errorf("%w: custom DNS requires at least one primary IPv4 or IPv6 server", ErrInvalidDNSAddress)
	}
	for _, s := range []string{cfg.PrimaryV4, cfg.SecondaryV4} {
		if s == "" {
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil || !addr.Is4() {
			return fmt.Errorf("%w: invalid IPv4 address %q", ErrInvalidDNSAddress, s)
		}
		if !usableResolver(addr) {
			return fmt.Errorf("%w: %q is not a usable unicast resolver address", ErrInvalidDNSAddress, s)
		}
	}
	for _, s := range []string{cfg.PrimaryV6, cfg.SecondaryV6} {
		if s == "" {
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil || !addr.Is6() {
			return fmt.Errorf("%w: invalid IPv6 address %q", ErrInvalidDNSAddress, s)
		}
		if !usableResolver(addr) {
			return fmt.Errorf("%w: %q is not a usable unicast resolver address", ErrInvalidDNSAddress, s)
		}
	}
	if cfg.SecondaryV4 != "" && cfg.SecondaryV4 == cfg.PrimaryV4 {
		return fmt.Errorf("%w: secondary IPv4 DNS must differ from primary", ErrInvalidDNSAddress)
	}
	if cfg.SecondaryV6 != "" && cfg.SecondaryV6 == cfg.PrimaryV6 {
		return fmt.Errorf("%w: secondary IPv6 DNS must differ from primary", ErrInvalidDNSAddress)
	}
	return nil
}

// usableResolver rejects addresses that cannot act as a remote DNS resolver
// (unspecified, loopback, link-local, multicast, broadcast, CGNAT).
func usableResolver(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 0 || b[0] == 127 || b[0] >= 224 {
			return false
		}
		if b[0] == 169 && b[1] == 254 {
			return false
		}
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return false
		}
	}
	return true
}

func (m *Manager) Set(cfg Config, connected bool) error {
	if err := Validate(cfg); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.configured = cfg
	if connected {
		if m.savedOrig == nil {
			orig := m.effective
			m.savedOrig = &orig
		}
		m.effective = cfg
	}
	return nil
}

func (m *Manager) ApplyForSession(profileDefaults Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.savedOrig == nil {
		orig := m.effective
		m.savedOrig = &orig
	}
	if m.configured.Mode == "custom" {
		m.effective = m.configured
	} else if profileDefaults.PrimaryV4 != "" || profileDefaults.PrimaryV6 != "" {
		m.effective = profileDefaults
	}
}

func (m *Manager) RestoreOnDisconnect() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.savedOrig != nil {
		m.effective = *m.savedOrig
		m.savedOrig = nil
	}
}

func (m *Manager) Get() State {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return State{
		Configured: m.configured,
		Effective:  m.effective,
	}
}
