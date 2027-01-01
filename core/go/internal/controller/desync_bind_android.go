//go:build android

package controller

import "syscall"

// bypassTUN returns a nil control on Android: an app cannot bind sockets to an
// interface with SO_BINDTODEVICE. The mobile bridge excludes the upstream
// sockets from the VpnService tunnel with VpnService.protect instead (to be
// wired when the Android bridge starts Desync mode). Until then the detail is
// logged and the dials go through the normal route.
func bypassTUN(excludeAdapter string) (control func(network, address string, c syscall.RawConn) error, detail string) {
	return nil, "Android binds upstream sockets with VpnService.protect (not wired yet); no socket-level interface bind is applied"
}
