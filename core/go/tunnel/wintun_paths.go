package tunnel

import (
	"path/filepath"
	"strings"
)

// wintunDLLName is the Wintun driver DLL shipped next to upnd.exe.
const wintunDLLName = "wintun.dll"

// wintunDLLPaths returns the full paths wintun.dll is loaded from, in order.
// Only the directory of the running executable and the installer's Program
// Files directory are searched. The current working directory and a bare
// "wintun.dll" name are never used: LoadLibrary would search the working
// directory first, which lets a DLL planted there run inside the elevated
// daemon (M13).
func wintunDLLPaths(exePath string) []string {
	var out []string
	add := func(p string) {
		for _, q := range out {
			if strings.EqualFold(q, p) {
				return
			}
		}
		out = append(out, p)
	}
	if exePath != "" {
		if abs, err := filepath.Abs(exePath); err == nil {
			exePath = abs
		}
		if dir := filepath.Dir(exePath); dir != "" && dir != "." && dir != string(filepath.Separator) {
			add(filepath.Join(dir, wintunDLLName))
		}
	}
	add(`C:\Program Files\UPN\` + wintunDLLName)
	return out
}

// wintunRequiredExports lists the Wintun C API functions loadWintun resolves.
// WintunAllocateSendPacket is part of the contract, not optional:
// WintunSendPacket only accepts a packet buffer returned by it (C1).
// TestWintunExportsMatchWindowsLoader checks this list against
// tunnel_windows.go so a refactor cannot drop one silently.
var wintunRequiredExports = []string{
	"WintunCreateAdapter",
	"WintunOpenAdapter",
	"WintunCloseAdapter",
	"WintunGetAdapterLUID",
	"WintunStartSession",
	"WintunEndSession",
	"WintunGetReadWaitEvent",
	"WintunReceivePacket",
	"WintunReleaseReceivePacket",
	"WintunAllocateSendPacket",
	"WintunSendPacket",
	"WintunGetRunningDriverVersion",
}
