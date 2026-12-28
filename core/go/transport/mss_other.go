//go:build !linux

package transport

import (
	"net"
	"syscall"
)

func mssControl(network, address string, c syscall.RawConn) error { return nil }

func setMSS(conn *net.TCPConn, mss int) {}
