//go:build linux

package desync

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// dialLoopbackTCP connects to ln and drains what the test writes, so the
// connection stays healthy.
func dialLoopbackTCP(t *testing.T, ln net.Listener) *net.TCPConn {
	t.Helper()
	accepted := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			close(accepted)
			return
		}
		defer conn.Close()
		close(accepted)
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		io.Copy(io.Discard, conn)
	}()
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	<-accepted
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		t.Fatalf("dial returned %T, want *net.TCPConn", conn)
	}
	return tcp
}

func TestTCPOpsSetAndRestoreTTL(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	tcp := dialLoopbackTCP(t, ln)
	ops := newTCPOps(tcp)

	level, opt, err := ops.ttlOption()
	if err != nil {
		t.Fatalf("ttlOption: %v", err)
	}
	if level != unix.IPPROTO_IP || opt != unix.IP_TTL {
		t.Fatalf("ttlOption = (%d, %d), want IPPROTO_IP/IP_TTL for an IPv4 socket", level, opt)
	}
	readTTL := func() int {
		raw, err := tcp.SyscallConn()
		if err != nil {
			t.Fatalf("SyscallConn: %v", err)
		}
		var v int
		var opErr error
		if err := raw.Control(func(fd uintptr) {
			v, opErr = unix.GetsockoptInt(int(fd), level, opt)
		}); err != nil {
			t.Fatalf("Control: %v", err)
		}
		if opErr != nil {
			t.Fatalf("getsockopt TTL: %v", opErr)
		}
		return v
	}

	before := readTTL()
	if before < 1 || before > 255 {
		t.Fatalf("initial TTL %d is outside 1..255", before)
	}
	if err := ops.restoreTTL(); err != nil {
		t.Fatalf("restoreTTL before any setTTL: %v", err)
	}
	if got := readTTL(); got != before {
		t.Errorf("restoreTTL without setTTL changed the TTL from %d to %d", before, got)
	}

	if err := ops.setTTL(1); err != nil {
		t.Fatalf("setTTL(1): %v", err)
	}
	if got := readTTL(); got != 1 {
		t.Errorf("TTL after setTTL(1) = %d, want 1", got)
	}
	if err := ops.setTTL(8); err != nil {
		t.Fatalf("setTTL(8): %v", err)
	}
	if got := readTTL(); got != 8 {
		t.Errorf("TTL after setTTL(8) = %d, want 8", got)
	}
	if err := ops.restoreTTL(); err != nil {
		t.Fatalf("restoreTTL: %v", err)
	}
	if got := readTTL(); got != before {
		t.Errorf("TTL after restoreTTL = %d, want the original %d", got, before)
	}

	// The remembered original survives further changes.
	if err := ops.setTTL(3); err != nil {
		t.Fatalf("setTTL(3): %v", err)
	}
	if err := ops.restoreTTL(); err != nil {
		t.Fatalf("restoreTTL: %v", err)
	}
	if got := readTTL(); got != before {
		t.Errorf("TTL after the second restoreTTL = %d, want the original %d", got, before)
	}

	for _, bad := range []int{0, -1, 256} {
		if err := ops.setTTL(bad); !errors.Is(err, ErrInvalidTTL) {
			t.Errorf("setTTL(%d) = %v, want ErrInvalidTTL", bad, err)
		}
	}
	if got := readTTL(); got != before {
		t.Errorf("an invalid setTTL changed the TTL to %d, want %d", got, before)
	}
}

func TestTCPOpsFakeRejectedOnLoopback(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	tcp := dialLoopbackTCP(t, ln)
	ops := newTCPOps(tcp)

	fake := bytes.Repeat([]byte{0x16}, 128)
	real := bytes.Repeat([]byte{0x17}, 128)
	if n, err := ops.sendFakePrefix(fake, real); n != 0 || !errors.Is(err, errFakeNotUseful) {
		t.Errorf("sendFakePrefix on loopback = (%d, %v), want (0, errFakeNotUseful)", n, err)
	}
	if n, err := ops.sendFakePrefix(nil, nil); n != 0 || !errors.Is(err, errFakeNotUseful) {
		t.Errorf("sendFakePrefix(empty) on loopback = (%d, %v), want (0, errFakeNotUseful)", n, err)
	}
}
