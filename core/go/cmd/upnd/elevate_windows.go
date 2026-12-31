//go:build windows

package main

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/upn-network/upn/core/go/internal/controller"
	"golang.org/x/sys/windows"
)

// elevateStampPath is the marker file recording when the last UAC request was
// started. The desktop app respawns upnd every few seconds while the core is
// not reachable, so without it every respawn would stack another UAC prompt.
// It lives in the invoking user's %LOCALAPPDATA%: the elevated child may run
// as a different administrator account with a different profile.
func elevateStampPath() string {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		return ""
	}
	return filepath.Join(local, "UPN", "elevate-attempt")
}

func elevationInFlightNow(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return elevationInFlight(info.ModTime(), time.Now(), elevatePromptCooldown)
}

func markElevationAttempt(path string) {
	if path == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	_ = os.WriteFile(path, []byte(time.Now().Format(time.RFC3339)+"\n"), 0o600)
}

func clearElevationAttempt(path string) {
	if path == "" {
		return
	}
	_ = os.Remove(path)
}

// isElevated reports whether this process runs with administrator rights.
func isElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// maybeSelfElevate relaunches upnd with administrator rights through UAC when
// it is not elevated, because creating the Wintun adapter of Windows TUN mode
// requires them (M21). It returns true when an elevated instance was started
// (or is starting) and the current process should exit.
//
// If the user declines the UAC prompt the daemon keeps running unelevated:
// System Proxy mode works without administrator rights, and TUN activation
// fails with tunnel.ErrPermissionDenied (the controller falls back to System
// Proxy and the status says "run upnd as administrator"). An unelevated daemon
// later replaced by an elevated one yields the IPC instead of blocking it (see
// ipc/server_windows.go), and watchTunElevation asks for UAC again when the
// user selects TUN mode.
func maybeSelfElevate(o elevateOptions) bool {
	stamp := elevateStampPath()
	if o.NoElevate {
		if !isElevated() {
			log.Printf("not elevated (--no-elevate): Windows TUN mode is unavailable, System Proxy mode still works")
		}
		return false
	}
	if isElevated() {
		clearElevationAttempt(stamp)
		log.Printf("running with administrator rights: Windows TUN mode is available")
		return false
	}
	if elevationInFlightNow(stamp) {
		log.Printf("not elevated yet: a UAC request was started less than %s ago; leaving the IPC to the elevated upnd instance and exiting", elevatePromptCooldown)
		return true
	}
	if startElevated(o) {
		return true
	}
	return false
}

// startElevated asks Windows for administrator rights through UAC. It returns
// true when the elevated instance was launched (the caller should exit).
func startElevated(o elevateOptions) bool {
	exe, err := os.Executable()
	if err != nil {
		log.Printf("elevation skipped: cannot locate the upnd executable: %v", err)
		return false
	}
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return false
	}
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return false
	}
	args, err := windows.UTF16PtrFromString(elevateArgs(o))
	if err != nil {
		return false
	}
	markElevationAttempt(elevateStampPath())
	if err := windows.ShellExecute(0, verb, file, args, nil, windows.SW_HIDE); err != nil {
		hint := ""
		var errno syscall.Errno
		if errors.As(err, &errno) {
			hint = elevationHint(uintptr(errno))
		}
		if hint == "" {
			log.Printf("not elevated (%v): Windows TUN mode needs administrator rights; continuing without them (System Proxy mode still works)", err)
		} else {
			log.Printf("not elevated (%v): %s; continuing without them (System Proxy mode still works)", err, hint)
		}
		return false
	}
	log.Printf("restarting upnd elevated through UAC for Windows TUN mode")
	return true
}

// watchTunElevation asks for administrator rights again when the user selects
// TUN mode while an unelevated daemon is running and the activation failed
// only because of missing privileges. That lets TUN mode start without
// restarting UPN: the elevated instance signals the unelevated one to yield
// the IPC (ipc/server_windows.go).
func watchTunElevation(ctrl *controller.Controller, o elevateOptions) {
	if o.NoElevate || isElevated() {
		return
	}
	attempts := 0
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		if attempts >= maxTunElevationAttempts {
			return
		}
		if !tunNeedsElevation(ctrl.Status().FallbackReason) {
			continue
		}
		if elevationInFlightNow(elevateStampPath()) {
			continue
		}
		attempts++
		log.Printf("TUN mode was requested but upnd is not elevated: asking for administrator rights through UAC (attempt %d/%d)", attempts, maxTunElevationAttempts)
		startElevated(o)
	}
}
