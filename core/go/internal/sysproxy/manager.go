// Package sysproxy applies and restores the Windows WinINet system proxy.
// Changes are recorded in a durable write-ahead transaction so a crash or
// forced termination can be recovered on the next start without overwriting
// settings that the user or another application changed afterwards.
package sysproxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
)

var errNoBackup = errors.New("no system proxy transaction")

// ErrUnsupported is returned by Enable on platforms where UPN does not
// manage the system proxy (everything except Windows). The controller treats
// it as "System Proxy mode is not available here" and keeps the session up
// with the local proxy only, instead of failing the connection (M12).
var ErrUnsupported = errors.New("system proxy is not supported on this platform")

// snapshot is the user's proxy configuration before UPN changed it.
type snapshot struct {
	ProxyEnable    uint32 `json:"proxy_enable"`
	ProxyServer    string `json:"proxy_server"`
	HasProxyServer bool   `json:"has_proxy_server"`
	ProxyOverride  string `json:"proxy_override"`
	HasOverride    bool   `json:"has_proxy_override"`
	AutoConfigURL  string `json:"auto_config_url"`
	HasAutoConfig  bool   `json:"has_auto_config_url"`
}

type transaction struct {
	ProxyAddr string   `json:"proxy_addr"`
	Previous  snapshot `json:"previous"`
}

// backend abstracts the operating system registry and the transaction file so
// the state machine is testable on any platform.
type backend interface {
	Read() (snapshot, error)
	Apply(proxyAddr string) error
	Restore(previous snapshot) error
	Notify()
	ReadBackup() ([]byte, error)
	WriteBackup(data []byte) error
	DeleteBackup() error
}

type Manager struct {
	mu sync.Mutex
	b  backend
}

func newManager(b backend) *Manager {
	return &Manager{b: b}
}

// Enable captures the current proxy state, persists the transaction, and then
// applies the UPN proxy. On failure the previous state is restored immediately.
func (m *Manager) Enable(proxyAddr string) error {
	if proxyAddr == "" {
		return errors.New("empty system proxy address")
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	// Finish any transaction left behind by an earlier crash before capturing
	// a fresh baseline.
	if err := m.releaseLocked(); err != nil {
		return err
	}

	previous, err := m.b.Read()
	if err != nil {
		return fmt.Errorf("capture system proxy state: %w", err)
	}
	encoded, err := json.Marshal(transaction{ProxyAddr: proxyAddr, Previous: previous})
	if err != nil {
		return err
	}
	if err := m.b.WriteBackup(encoded); err != nil {
		return fmt.Errorf("persist system proxy transaction: %w", err)
	}
	if err := m.b.Apply(proxyAddr); err != nil {
		rollbackErr := m.b.Restore(previous)
		m.b.Notify()
		_ = m.b.DeleteBackup()
		if rollbackErr != nil {
			return fmt.Errorf("apply system proxy: %w (rollback failed: %v)", err, rollbackErr)
		}
		return fmt.Errorf("apply system proxy: %w", err)
	}
	m.b.Notify()
	return nil
}

// Disable restores the captured state, but only if the active proxy is still
// the one UPN applied. Settings changed by someone else are left untouched.
func (m *Manager) Disable() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.releaseLocked()
}

// Recover processes a transaction left behind by a previous process.
func (m *Manager) Recover() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.releaseLocked()
}

func (m *Manager) releaseLocked() error {
	raw, err := m.b.ReadBackup()
	if errors.Is(err, errNoBackup) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read system proxy transaction: %w", err)
	}
	var tx transaction
	if err := json.Unmarshal(raw, &tx); err != nil {
		_ = m.b.DeleteBackup()
		return fmt.Errorf("system proxy transaction is corrupt: %w", err)
	}
	current, err := m.b.Read()
	if err != nil {
		return fmt.Errorf("read system proxy state: %w", err)
	}
	if current.ProxyEnable == 0 || current.ProxyServer != tx.ProxyAddr {
		// The proxy was changed after UPN applied it. Keep the newer setting.
		return m.b.DeleteBackup()
	}
	if err := m.b.Restore(tx.Previous); err != nil {
		return fmt.Errorf("restore system proxy: %w", err)
	}
	m.b.Notify()
	if err := m.b.DeleteBackup(); err != nil {
		return fmt.Errorf("clear system proxy transaction: %w", err)
	}
	return nil
}

var (
	defaultMu      sync.Mutex
	defaultManager *Manager
)

func platformManager() *Manager {
	defaultMu.Lock()
	defer defaultMu.Unlock()
	if defaultManager == nil {
		defaultManager = newManager(newPlatformBackend())
	}
	return defaultManager
}

// Enable applies the UPN proxy on the current platform.
func Enable(proxyAddr string) error { return platformManager().Enable(proxyAddr) }

// Disable restores the pre-UPN proxy configuration on the current platform.
func Disable() error { return platformManager().Disable() }

// RecoverIfNeeded finishes a proxy transaction interrupted by a crash.
func RecoverIfNeeded() error { return platformManager().Recover() }
