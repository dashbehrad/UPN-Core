//go:build windows

package sysproxy

import (
	"sync"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

var (
	wininet                  = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOptionW   = wininet.NewProc("InternetSetOptionW")
	mu                       sync.Mutex
	savedPrev                bool
	prevProxyEnable          uint32
	prevProxyServer          string
	prevHadProxyServer       bool
)

func notifyWinInet() {
	const (
		internetOptionRefresh         = 37
		internetOptionSettingsChanged = 39
	)
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
}

func Enable(proxyAddr string) error {
	mu.Lock()
	defer mu.Unlock()

	k, _, err := registry.CreateKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	if !savedPrev {
		if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
			prevProxyEnable = uint32(v)
		} else {
			prevProxyEnable = 0
		}
		if s, _, err := k.GetStringValue("ProxyServer"); err == nil {
			prevProxyServer = s
			prevHadProxyServer = true
		} else {
			prevHadProxyServer = false
		}
		savedPrev = true
	}

	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		return err
	}
	if err := k.SetStringValue("ProxyServer", proxyAddr); err != nil {
		return err
	}
	_ = k.SetStringValue("ProxyOverride", "localhost;127.*;10.*;172.16.*;192.168.*;<local>")
	notifyWinInet()
	return nil
}

func Disable() error {
	mu.Lock()
	defer mu.Unlock()

	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	if savedPrev {
		_ = k.SetDWordValue("ProxyEnable", prevProxyEnable)
		if prevHadProxyServer {
			_ = k.SetStringValue("ProxyServer", prevProxyServer)
		} else {
			_ = k.DeleteValue("ProxyServer")
		}
		savedPrev = false
	} else {
		_ = k.SetDWordValue("ProxyEnable", 0)
	}
	notifyWinInet()
	return nil
}
