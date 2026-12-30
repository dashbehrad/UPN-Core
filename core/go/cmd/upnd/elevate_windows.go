//go:build windows

package main

import (
	"log"
	"os"

	"golang.org/x/sys/windows"
)

// maybeSelfElevate relaunches upnd with administrator rights through UAC when
// it is not elevated, because creating the Wintun adapter of Windows TUN mode
// requires them (M21). It returns true when an elevated instance was started
// and the current process should exit.
//
// If the user declines the UAC prompt the daemon keeps running unelevated:
// System Proxy mode works without administrator rights, and TUN activation
// fails with tunnel.ErrPermissionDenied, which the controller turns into the
// automatic fallback to System Proxy.
func maybeSelfElevate(o elevateOptions) bool {
	if o.NoElevate || windows.GetCurrentProcessToken().IsElevated() {
		return false
	}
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
	if err := windows.ShellExecute(0, verb, file, args, nil, windows.SW_HIDE); err != nil {
		log.Printf("not elevated (%v): Windows TUN mode needs administrator rights; continuing without them (System Proxy mode still works)", err)
		return false
	}
	log.Printf("restarting upnd elevated through UAC for Windows TUN mode")
	return true
}
