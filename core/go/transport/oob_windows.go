//go:build windows

package transport

import (
	"errors"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

const msgOOB = 1

var (
	ws2_32   = windows.NewLazySystemDLL("ws2_32.dll")
	procSend = ws2_32.NewProc("send")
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
		buf := []byte{b}
		r1, _, e1 := procSend.Call(fd, uintptr(unsafe.Pointer(&buf[0])), 1, msgOOB)
		if int32(r1) == -1 {
			if e1 != nil {
				sendErr = e1
			} else {
				sendErr = errors.New("send MSG_OOB failed")
			}
		}
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	return sendErr
}
