//go:build !windows

package main

// maybeSelfElevate is a no-op outside Windows: the Linux daemon is started by
// systemd as root or by an administrator with sudo, and the other platforms
// have no TUN implementation.
func maybeSelfElevate(elevateOptions) bool { return false }
