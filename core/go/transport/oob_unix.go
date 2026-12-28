//go:build !windows

package transport

import (
	"net"
	"syscall"
)

func sendOOB(conn net.Conn, b byte) error {
	tcp := underlyingTCP(conn)
	if tcp == nil {
		return nil
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return err
	}
	var sendErr error
	ctrlErr := raw.Control(func(fd uintptr) {
		sendErr = syscall.Sendto(int(fd), []byte{b}, syscall.MSG_OOB, nil)
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	return sendErr
}
