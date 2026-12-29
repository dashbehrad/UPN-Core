//go:build !linux && !windows

package tunnel

import "os"

func checkPrivileged() bool { return os.Geteuid() == 0 }

func checkDriverAvailable() bool { return false }

func defaultAdapterName() string { return DefaultAdapterNameLinux }

func platformActivate(Config) (Device, error) {
	return nil, ErrNotImplemented
}
