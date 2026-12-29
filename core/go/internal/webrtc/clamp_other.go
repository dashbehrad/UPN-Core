//go:build !linux

package webrtc

import "syscall"

// clampControl is a no-op off Linux: TCP_MAXSEG is only set on the Linux
// server socket. (The server itself is Linux; this keeps the package
// buildable for the cross-platform client.)
func clampControl(mss int) func(network, address string, c syscall.RawConn) error {
	return nil
}
