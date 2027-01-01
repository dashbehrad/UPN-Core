//go:build !linux && !windows

package controller

import "syscall"

// bypassTUN has no per-interface socket bind on this platform, so it returns a
// nil control and the reason. The mobile bridge binds Android sockets with
// VpnService.protect instead; on the remaining platforms (macOS, js/wasm) the
// bind is not available yet and the caller logs the detail.
func bypassTUN(excludeAdapter string) (control func(network, address string, c syscall.RawConn) error, detail string) {
	return nil, "binding upstream sockets to the physical interface is not implemented on this platform"
}
