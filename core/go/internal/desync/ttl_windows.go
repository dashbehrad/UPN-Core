//go:build windows

package desync

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/windows"
)

// ttlOption returns the setsockopt level and option that set the TTL of o's
// socket: IP_TTL for an IPv4 socket, including one using an IPv4-mapped
// address, and IPV6_UNICAST_HOPS for an IPv6 socket.
func (o *tcpOps) ttlOption() (level, opt int, err error) {
	local, ok := o.conn.LocalAddr().(*net.TCPAddr)
	if !ok || local == nil {
		return 0, 0, errors.New("desync: local address is not a TCP address")
	}
	if local.IP.To4() != nil {
		return windows.IPPROTO_IP, windows.IP_TTL, nil
	}
	return windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS, nil
}

// setTTL sets the TTL of the socket to ttl. Before the first change it reads
// the current TTL and remembers it, so restoreTTL can put it back. It uses
// golang.org/x/sys/windows on the socket handle from SyscallConn, since the
// syscall package lacks the socket options on Windows.
func (o *tcpOps) setTTL(ttl int) error {
	if ttl < 1 || ttl > 255 {
		return fmt.Errorf("%w: %d", ErrInvalidTTL, ttl)
	}
	level, opt, err := o.ttlOption()
	if err != nil {
		return err
	}
	raw, err := o.conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("desync: control socket: %w", err)
	}
	var opErr error
	if err := raw.Control(func(fd uintptr) {
		o.mu.Lock()
		defer o.mu.Unlock()
		if !o.origSet {
			cur, gerr := windows.GetsockoptInt(windows.Handle(fd), level, opt)
			if gerr != nil {
				opErr = fmt.Errorf("desync: read TTL: %w", gerr)
				return
			}
			o.origTTL = cur
			o.origSet = true
		}
		if serr := windows.SetsockoptInt(windows.Handle(fd), level, opt, ttl); serr != nil {
			opErr = fmt.Errorf("desync: set TTL %d: %w", ttl, serr)
		}
	}); err != nil {
		return fmt.Errorf("desync: control socket: %w", err)
	}
	return opErr
}

// restoreTTL puts back the TTL the socket had before the first setTTL call. It
// does nothing when setTTL was never called.
func (o *tcpOps) restoreTTL() error {
	o.mu.Lock()
	changed := o.origSet
	o.mu.Unlock()
	if !changed {
		return nil
	}
	level, opt, err := o.ttlOption()
	if err != nil {
		return err
	}
	raw, err := o.conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("desync: control socket: %w", err)
	}
	var opErr error
	if err := raw.Control(func(fd uintptr) {
		o.mu.Lock()
		defer o.mu.Unlock()
		if !o.origSet {
			return
		}
		if serr := windows.SetsockoptInt(windows.Handle(fd), level, opt, o.origTTL); serr != nil {
			opErr = fmt.Errorf("desync: restore TTL %d: %w", o.origTTL, serr)
		}
	}); err != nil {
		return fmt.Errorf("desync: control socket: %w", err)
	}
	return opErr
}
