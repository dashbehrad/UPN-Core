package sysproxy

import (
	"os"
	"strings"
	"testing"
)

// TestWindowsApplyClearsAutoConfigURL checks the Windows backend clears the
// PAC URL while UPN's manual proxy is active. WinINet gives a PAC script
// priority over ProxyEnable/ProxyServer, so leaving AutoConfigURL in place
// sends the browser's traffic past UPN (M11). The registry itself is not
// available on Linux, so this is a source-level guard; Restore's handling of
// AutoConfigURL is covered by the fake-backend tests in manager_test.go.
func TestWindowsApplyClearsAutoConfigURL(t *testing.T) {
	src, err := os.ReadFile("sysproxy_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	start := strings.Index(body, "func (b *windowsBackend) Apply(")
	if start < 0 {
		t.Fatal("windowsBackend.Apply not found")
	}
	end := strings.Index(body[start:], "\nfunc ")
	if end < 0 {
		end = len(body) - start
	}
	apply := body[start : start+end]
	if !strings.Contains(apply, `DeleteValue("AutoConfigURL")`) {
		t.Error("windowsBackend.Apply must delete AutoConfigURL while the proxy is enabled (M11)")
	}
	if !strings.Contains(apply, "registry.ErrNotExist") {
		t.Error("windowsBackend.Apply must tolerate a missing AutoConfigURL value")
	}
	// And Restore must still put it back.
	restoreStart := strings.Index(body, "func (b *windowsBackend) Restore(")
	if restoreStart < 0 {
		t.Fatal("windowsBackend.Restore not found")
	}
	restore := body[restoreStart:]
	if !strings.Contains(restore, `setOrDeleteString(k, "AutoConfigURL"`) {
		t.Error("windowsBackend.Restore must restore AutoConfigURL")
	}
}

// TestFakeBackendRoundTripKeepsPAC checks the manager's transaction restores
// the PAC URL captured before Enable.
func TestFakeBackendRoundTripKeepsPAC(t *testing.T) {
	user := snapshot{ProxyEnable: 0, AutoConfigURL: "http://wpad.corp/proxy.pac", HasAutoConfig: true}
	fb := &fakeBackend{current: user}
	m := newManager(fb)
	if err := m.Enable("127.0.0.1:1080"); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	// Simulate the Windows backend, which clears the PAC while enabled.
	fb.current.AutoConfigURL = ""
	fb.current.HasAutoConfig = false
	if err := m.Disable(); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	if fb.current.AutoConfigURL != user.AutoConfigURL || !fb.current.HasAutoConfig {
		t.Fatalf("AutoConfigURL after Disable = %q (present %v), want %q", fb.current.AutoConfigURL, fb.current.HasAutoConfig, user.AutoConfigURL)
	}
}

// TestUnixEnableReportsUnsupported checks that on non-Windows platforms
// Enable says so with ErrUnsupported rather than silently claiming success
// (M12).
func TestUnixEnableReportsUnsupported(t *testing.T) {
	if os.Getenv("GOOS") == "windows" {
		t.Skip("unix-only")
	}
	src, err := os.ReadFile("sysproxy_unix.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "return ErrUnsupported") {
		t.Fatal("unix noop backend must return ErrUnsupported from Apply (M12)")
	}
}
