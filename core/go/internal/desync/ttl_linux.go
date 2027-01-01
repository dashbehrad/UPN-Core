//go:build linux

package desync

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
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
		return unix.IPPROTO_IP, unix.IP_TTL, nil
	}
	return unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, nil
}

// setTTL sets the TTL of the socket to ttl. Before the first change it reads
// the current TTL and remembers it, so restoreTTL can put it back.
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
			cur, gerr := unix.GetsockoptInt(int(fd), level, opt)
			if gerr != nil {
				opErr = fmt.Errorf("desync: read TTL: %w", gerr)
				return
			}
			o.origTTL = cur
			o.origSet = true
		}
		if serr := unix.SetsockoptInt(int(fd), level, opt, ttl); serr != nil {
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
		if serr := unix.SetsockoptInt(int(fd), level, opt, o.origTTL); serr != nil {
			opErr = fmt.Errorf("desync: restore TTL %d: %w", o.origTTL, serr)
		}
	}); err != nil {
		return fmt.Errorf("desync: control socket: %w", err)
	}
	return opErr
}
