//go:build !windows

package main

import (
	"os"

	"github.com/upn-network/upn/core/go/internal/controller"
)

// maybeSelfElevate is a no-op outside Windows: the Linux daemon is started by
// systemd as root or by an administrator with sudo, and the other platforms
// have no TUN implementation.
func maybeSelfElevate(elevateOptions) bool { return false }

// isElevated reports whether this process has the privileges TUN mode needs.
func isElevated() bool { return os.Geteuid() == 0 }

// watchTunElevation is Windows-only: other platforms have no UAC.
func watchTunElevation(*controller.Controller, elevateOptions) {}
