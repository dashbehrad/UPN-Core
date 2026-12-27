//go:build windows

package tunnel

import "golang.org/x/sys/windows"

func checkPrivileged() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}
