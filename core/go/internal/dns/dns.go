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

func NewManager() *Manager {
	def := Config{
		Mode:      "auto",
		PrimaryV4: "1.1.1.1",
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
	}
	for _, s := range []string{cfg.PrimaryV6, cfg.SecondaryV6} {
		if s == "" {
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil || !addr.Is6() {
			return fmt.Errorf("%w: invalid IPv6 address %q", ErrInvalidDNSAddress, s)
		}
	}
	return nil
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
