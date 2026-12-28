//go:build !windows && !linux

package transport

import "net"

func detectClientApp(localAddr, remoteAddr net.Addr) string { return "" }
