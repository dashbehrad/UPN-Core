//go:build linux

package transport

import (
	"context"
	"net"
	"syscall"
	"time"
)

const ipMtuOption = 14

// PathMTU connects to endpoint and reports the kernel's discovered path MTU.
func PathMTU(ctx context.Context, endpoint string) (int, error) {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return 0, nil
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return 0, err
	}
	mtu := 0
	var getErr error
	ctrlErr := raw.Control(func(fd uintptr) {
		mtu, getErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, ipMtuOption)
	})
	if ctrlErr != nil {
		return 0, ctrlErr
	}
	if getErr != nil {
		return 0, getErr
	}
	return mtu, nil
}
