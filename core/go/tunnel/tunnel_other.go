//go:build !linux && !windows

package tunnel

import "os"

func checkPrivileged() bool { return os.Geteuid() == 0 }

// privilegeHint tells the user what to do about missing root rights.
func privilegeHint() string { return "run upnd as root (sudo)" }

// driverMissingError is ErrDriverMissing on platforms without a TUN driver.
func driverMissingError() error { return ErrDriverMissing }

func checkDriverAvailable() bool { return false }

func defaultAdapterName() string { return DefaultAdapterNameLinux }

func platformActivate(Config) (Device, error) {
	return nil, ErrNotImplemented
}
