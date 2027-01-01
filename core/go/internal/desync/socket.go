package desync

import (
	"errors"
	"net"
	"sync"
)

// ErrTTLUnsupported is returned by setTTL and restoreTTL on platforms where
// the socket TTL cannot be changed.
var ErrTTLUnsupported = errors.New("desync: changing the socket TTL is not supported on this platform")

// ErrFakeUnsupported is returned by sendFakePrefix on platforms without a
// fake-prefix send path.
var ErrFakeUnsupported = errors.New("desync: sending a fake prefix is not supported on this platform")

// errFakeNotUseful is returned by sendFakePrefix when the destination is on
// the local host, link or a multicast group: a packet with TTL 1 still reaches
// it, so a fake prefix would corrupt the stream.
var errFakeNotUseful = errors.New("desync: destination is local, fake prefix skipped")

// socketOps is what the ClientHello sender does to a TCP connection. Tests
// inject a recording implementation.
type socketOps interface {
	// write writes p to the connection.
	write(p []byte) (int, error)
	// setTTL sets the TTL (IPv4) or hop limit (IPv6) of the packets sent on
	// the connection. The first call remembers the value to restore.
	setTTL(ttl int) error
	// restoreTTL restores the TTL the connection had before the first setTTL
	// call. It does nothing when setTTL was never called.
	restoreTTL() error
	// sendFakePrefix puts fake on the wire as the next bytes of the stream,
	// with the TTL the caller has already set, and then replaces the memory
	// the kernel holds for those bytes with real, so that the kernel's
	// retransmission carries real. It returns how many bytes of sequence space
	// it consumed; those bytes already hold real. A count of zero with an
	// error means nothing was sent and the caller may send the real bytes
	// itself.
	sendFakePrefix(fake, real []byte) (int, error)
}

// tcpOps implements socketOps on a *net.TCPConn. Go sets TCP_NODELAY on TCP
// connections by default, so each write of a segment is pushed as its own TCP
// segment instead of being held back by Nagle.
type tcpOps struct {
	conn *net.TCPConn

	mu      sync.Mutex
	origTTL int
	origSet bool
}

// newTCPOps returns the socketOps of conn.
func newTCPOps(conn *net.TCPConn) *tcpOps {
	return &tcpOps{conn: conn}
}

// write writes p to the connection.
func (o *tcpOps) write(p []byte) (int, error) {
	return o.conn.Write(p)
}

// checkFakeUseful returns errFakeNotUseful when a packet sent to the
// connection's destination with TTL 1 would still arrive: loopback,
// link-local and multicast destinations are not routed, so TTL 1 does not
// stop them and a fake prefix would be delivered before the real bytes. An
// unknown address type is treated as routed.
func (o *tcpOps) checkFakeUseful() error {
	remote, ok := o.conn.RemoteAddr().(*net.TCPAddr)
	if !ok || remote == nil || remote.IP == nil {
		return nil
	}
	ip := remote.IP
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return errFakeNotUseful
	}
	return nil
}
