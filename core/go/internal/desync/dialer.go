package desync

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// ErrUnsupportedNetwork is returned by Dialer.Dial and Dialer.DialContext for
// a network other than tcp, tcp4 and tcp6.
var ErrUnsupportedNetwork = errors.New("desync: only tcp, tcp4 and tcp6 networks are supported")

// Dialer opens TCP connections whose first TLS ClientHello is sent with the
// configured Desync strategy. The zero Config means DefaultConfig.
type Dialer struct {
	// Config is the Desync configuration of the connections; its zero value
	// is normalized to DefaultConfig.
	Config Config
	// Dialer is the underlying dialer. Nil means a dialer with a 10 second
	// timeout and a 30 second keep-alive.
	Dialer *net.Dialer
}

// NewDialer returns a Dialer for cfg, normalized, with a 10 second dial
// timeout.
func NewDialer(cfg Config) *Dialer {
	return &Dialer{
		Config: cfg.Normalize(),
		Dialer: &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second},
	}
}

// underlying returns the net.Dialer to use.
func (d *Dialer) underlying() *net.Dialer {
	if d != nil && d.Dialer != nil {
		return d.Dialer
	}
	return &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
}

// config returns the normalized configuration of d.
func (d *Dialer) config() Config {
	if d == nil {
		return DefaultConfig()
	}
	return d.Config.Normalize()
}

// DialContext connects to addr on network, which must be tcp, tcp4 or tcp6,
// and returns a *Conn whose first ClientHello write is desynchronized.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedNetwork, network)
	}
	cfg := d.config()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("desync: invalid config: %w", err)
	}
	conn, err := d.underlying().DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		conn.Close()
		return nil, fmt.Errorf("desync: dial %s %s: got %T, want *net.TCPConn", network, addr, conn)
	}
	return newConn(tcp, cfg), nil
}

// Dial connects to addr on network, which must be tcp, tcp4 or tcp6, and
// returns a *Conn whose first ClientHello write is desynchronized.
func (d *Dialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

// Conn is a TCP connection whose first write, when it is a TLS ClientHello, is
// sent with the configured Desync strategy. Reads, deadlines, addresses and
// every later write pass straight through to the embedded *net.TCPConn. It is
// safe for concurrent use.
type Conn struct {
	*net.TCPConn
	cfg Config
	ops socketOps

	mu   sync.Mutex
	buf  []byte // buffered bytes of the first write(s), while intercepting
	done bool   // interception is over; later writes pass through
}

// newConn wraps conn with the Desync interception of cfg.
func newConn(conn *net.TCPConn, cfg Config) *Conn {
	return &Conn{TCPConn: conn, cfg: cfg.Normalize(), ops: newTCPOps(conn)}
}

// States of inspectFirstWrite.
const (
	needMore = iota
	notTLS
	complete
)

// inspectFirstWrite classifies the first bytes of a connection. complete means
// the buffer holds one whole TLS handshake record and total is its length;
// notTLS means the bytes cannot be the start of a TLS handshake record (plain
// HTTP, for one); needMore means more bytes are needed to tell.
func inspectFirstWrite(buf []byte) (total int, state int) {
	if len(buf) == 0 {
		return 0, needMore
	}
	if buf[0] != tlsRecordTypeHandshake {
		return 0, notTLS
	}
	if len(buf) < 2 {
		return 0, needMore
	}
	if buf[1] != 0x03 {
		return 0, notTLS
	}
	if len(buf) < recordHeaderLen {
		return 0, needMore
	}
	payload := int(binary.BigEndian.Uint16(buf[3:5]))
	if payload == 0 || payload > maxRecordPayload {
		return 0, notTLS
	}
	total = recordHeaderLen + payload
	if len(buf) < total {
		return 0, needMore
	}
	return total, complete
}

// Write buffers the first bytes of the connection until they form a complete
// TLS record. If that record is a ClientHello, it is sent with the configured
// strategy and Write returns len(b). Anything else, including plain HTTP, a
// record that is not a ClientHello and a malformed hello, is written through
// untouched and later writes are not intercepted. A ClientHello that spans
// several writes is accumulated and sent once it is complete.
func (c *Conn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return c.TCPConn.Write(b)
	}
	if len(b) == 0 {
		return 0, nil
	}
	c.buf = append(c.buf, b...)
	total, state := inspectFirstWrite(c.buf)
	if state == notTLS {
		return c.passThroughLocked(len(b))
	}
	if state == needMore {
		return len(b), nil
	}
	hello, err := ParseClientHello(c.buf[:total])
	if err != nil {
		return c.passThroughLocked(len(b))
	}
	rest := c.buf[total:]
	c.done = true
	c.buf = nil
	if err := sendHello(c.ops, hello.Raw(), c.cfg); err != nil {
		return 0, err
	}
	if len(rest) > 0 {
		if _, err := c.TCPConn.Write(rest); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

// passThroughLocked writes everything buffered to the connection untouched and
// stops intercepting. n is the length of the caller's last write, reported as
// written on success.
func (c *Conn) passThroughLocked(n int) (int, error) {
	c.done = true
	buf := c.buf
	c.buf = nil
	if len(buf) > 0 {
		if _, err := c.TCPConn.Write(buf); err != nil {
			return 0, err
		}
	}
	return n, nil
}
