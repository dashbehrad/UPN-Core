//go:build windows

package sysproxy

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	internetSettingsKey  = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	defaultProxyOverride = `localhost;127.*;10.*;172.16.*;192.168.*;<local>`
)

var (
	wininet                = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOptionW = wininet.NewProc("InternetSetOptionW")
)

type windowsBackend struct{}

func newPlatformBackend() backend { return &windowsBackend{} }

func notifyWinInet() {
	const (
		internetOptionRefresh         = 37
		internetOptionSettingsChanged = 39
	)
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
}

func (b *windowsBackend) Notify() { notifyWinInet() }

func (b *windowsBackend) Read() (snapshot, error) {
	var snap snapshot
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE)
	if err != nil {
		return snap, err
	}
	defer k.Close()

	if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
		snap.ProxyEnable = uint32(v)
	}
	if v, _, err := k.GetStringValue("ProxyServer"); err == nil {
		snap.ProxyServer = v
		snap.HasProxyServer = true
	}
	if v, _, err := k.GetStringValue("ProxyOverride"); err == nil {
		snap.ProxyOverride = v
		snap.HasOverride = true
	}
	if v, _, err := k.GetStringValue("AutoConfigURL"); err == nil {
		snap.AutoConfigURL = v
		snap.HasAutoConfig = true
	}
	return snap, nil
}

func (b *windowsBackend) Apply(proxyAddr string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		return err
	}
	if err := k.SetStringValue("ProxyServer", proxyAddr); err != nil {
		return err
	}
	if err := k.SetStringValue("ProxyOverride", defaultProxyOverride); err != nil {
		return err
	}
	// WinINet prefers a PAC script over the manual proxy: with AutoConfigURL
	// still set (WPAD or a corporate PAC) Windows would keep sending traffic
	// to the PAC's proxy and bypass UPN completely (M11). Clear it while the
	// session is up; Restore puts the original value back (the snapshot keeps
	// it). DeleteValue reports ErrNotExist when there was no PAC.
	if err := k.DeleteValue("AutoConfigURL"); err != nil && err != registry.ErrNotExist {
		return err
	}
	return nil
}

func setOrDeleteString(k registry.Key, name, value string, present bool) error {
	if present {
		return k.SetStringValue(name, value)
	}
	if err := k.DeleteValue(name); err != nil && err != registry.ErrNotExist {
		return err
	}
	return nil
}

func (b *windowsBackend) Restore(previous snapshot) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.SetDWordValue("ProxyEnable", previous.ProxyEnable); err != nil {
		return err
	}
	if err := setOrDeleteString(k, "ProxyServer", previous.ProxyServer, previous.HasProxyServer); err != nil {
		return err
	}
	if err := setOrDeleteString(k, "ProxyOverride", previous.ProxyOverride, previous.HasOverride); err != nil {
		return err
	}
	if err := setOrDeleteString(k, "AutoConfigURL", previous.AutoConfigURL, previous.HasAutoConfig); err != nil {
		return err
	}
	return nil
}

func transactionPath() string {
	if local := os.Getenv("LOCALAPPDATA"); local != "" {
		return filepath.Join(local, "UPN", "sysproxy-transaction.json")
	}
	return filepath.Join(os.TempDir(), "upn-sysproxy-transaction.json")
}

func (b *windowsBackend) ReadBackup() ([]byte, error) {
	raw, err := os.ReadFile(transactionPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errNoBackup
		}
		return nil, err
	}
	return raw, nil
}

func (b *windowsBackend) WriteBackup(data []byte) error {
	path := transactionPath()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "sysproxy-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("commit transaction file: %w", err)
	}
	cleanup = false
	return nil
}

func (b *windowsBackend) DeleteBackup() error {
	if err := os.Remove(transactionPath()); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
