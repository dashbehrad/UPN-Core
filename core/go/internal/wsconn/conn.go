// Package wsconn adapts a WebSocket connection to a net.Conn byte stream so
// the existing UPN1/UPN2 relays can run over WebSocket unchanged.
package wsconn

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  32 * 1024,
	WriteBufferSize: 32 * 1024,
	CheckOrigin:     func(*http.Request) bool { return true },
}

// Conn wraps a WebSocket connection as a net.Conn. Binary messages carry
// stream bytes; a zero-length binary message marks a write half-close (FIN) so
// proxied connections keep TCP half-close semantics.
type Conn struct {
	ws          *websocket.Conn
	msgReader   io.Reader
	msgEmpty    bool
	readMu      sync.Mutex
	writeMu     sync.Mutex
	writeClosed atomic.Bool
}

func New(ws *websocket.Conn) *Conn {
	ws.SetReadLimit(2 << 20)
	return &Conn{ws: ws}
}

func (c *Conn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		if c.msgReader == nil {
			mt, r, err := c.ws.NextReader()
			if err != nil {
				return 0, err
			}
			if mt != websocket.BinaryMessage && mt != websocket.TextMessage {
				continue
			}
			c.msgReader = r
			c.msgEmpty = true
		}
		n, err := c.msgReader.Read(p)
		if n > 0 {
			c.msgEmpty = false
			return n, nil
		}
		if err == io.EOF {
			empty := c.msgEmpty
			c.msgReader = nil
			if empty {
				// Zero-length binary message = FIN (half-close).
				return 0, io.EOF
			}
			continue
		}
		if err != nil {
			c.msgReader = nil
			return 0, err
		}
	}
}

func (c *Conn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.writeClosed.Load() {
		return 0, io.ErrClosedPipe
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.ws.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *Conn) CloseWrite() error {
	if c.writeClosed.Swap(true) {
		return nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.ws.WriteMessage(websocket.BinaryMessage, []byte{})
}

func (c *Conn) Close() error {
	c.writeClosed.Store(true)
	return c.ws.Close()
}

func (c *Conn) LocalAddr() net.Addr  { return c.ws.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr { return c.ws.RemoteAddr() }

// UnderlyingConn returns the wrapped transport connection so callers can send
// out-of-band TCP urgency notifications between WebSocket frames.
func (c *Conn) UnderlyingConn() net.Conn { return c.ws.UnderlyingConn() }

func (c *Conn) SetDeadline(t time.Time) error {
	if err := c.ws.SetReadDeadline(t); err != nil {
		return err
	}
	return c.ws.SetWriteDeadline(t)
}

func (c *Conn) SetReadDeadline(t time.Time) error  { return c.ws.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.ws.SetWriteDeadline(t) }

var _ net.Conn = (*Conn)(nil)

type hijackWriter struct {
	conn net.Conn
	br   *bufio.Reader
}

func (w *hijackWriter) Header() http.Header       { return make(http.Header) }
func (w *hijackWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func (w *hijackWriter) WriteHeader(int)           {}
func (w *hijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, bufio.NewReadWriter(w.br, bufio.NewWriter(w.conn)), nil
}

// Upgrade completes a WebSocket handshake on an accepted connection whose
// HTTP request has already been parsed from br.
func Upgrade(conn net.Conn, br *bufio.Reader, req *http.Request) (*Conn, error) {
	ws, err := upgrader.Upgrade(&hijackWriter{conn: conn, br: br}, req, nil)
	if err != nil {
		return nil, err
	}
	return New(ws), nil
}
