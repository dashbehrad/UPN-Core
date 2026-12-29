// Package transport is the local loopback proxy used by System Proxy mode:
// it accepts SOCKS5 and HTTP proxy connections from local applications and
// carries each one as an s-N stream on the active WebRTC session
// (transportiface.Session). Split-tunneling bypasses go out directly.
//
// The legacy UPN1-over-TLS/WebSocket upstreams, their connection pool, the
// certificate pinning and the DPI-evasion vectors were removed in M8: the only
// upstream is a WebRTC session.
package transport

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/upn-network/upn/core/go/internal/transportiface"
)

// LocalProxy is the loopback SOCKS5/HTTP proxy that carries proxied
// connections over s-N streams of the active session.
type LocalProxy struct {
	mu            sync.Mutex
	listener      net.Listener
	addr          string
	running       bool
	splitMode     string
	splitSelected []string
	// session is the WebRTC (transportiface) session used as the upstream:
	// dialUpstream opens an s-N stream on it.
	session transportiface.Session
	rxBytes atomic.Uint64
	txBytes atomic.Uint64
	cancel  context.CancelFunc
}

func NewLocalProxy() *LocalProxy {
	return &LocalProxy{}
}

// SetSession installs the tunnel session that carries new proxied
// connections. nil clears it: proxied connections then fail (unless the
// split-tunnel rules bypass them to a direct dial).
func (p *LocalProxy) SetSession(s transportiface.Session) {
	p.mu.Lock()
	p.session = s
	p.mu.Unlock()
}

func (p *LocalProxy) dialUpstream(ctx context.Context, target string) (net.Conn, error) {
	if p.shouldBypass(ctx, target) {
		return p.dialDirect(ctx, target)
	}
	p.mu.Lock()
	session := p.session
	p.mu.Unlock()
	if session == nil {
		return nil, errors.New("no active tunnel session")
	}
	st, err := session.OpenStream(ctx, target)
	if err != nil {
		return nil, err
	}
	return &streamConn{Stream: st}, nil
}

// streamConn adapts a transportiface.Stream (an s-N stream on a WebRTC
// session) to net.Conn so the relay code treats it like any other connection.
// Deadlines are not supported by the stream (the session's own idle timeout
// bounds it) and are accepted as no-ops.
type streamConn struct {
	transportiface.Stream
}

func (c *streamConn) SetDeadline(time.Time) error      { return nil }
func (c *streamConn) SetReadDeadline(time.Time) error  { return nil }
func (c *streamConn) SetWriteDeadline(time.Time) error { return nil }
func (c *streamConn) LocalAddr() net.Addr              { return streamAddr("stream-local") }
func (c *streamConn) RemoteAddr() net.Addr             { return streamAddr("stream-remote") }

type streamAddr string

func (a streamAddr) Network() string { return "upn-stream" }
func (a streamAddr) String() string  { return string(a) }

func (p *LocalProxy) Start(bindAddr string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.running {
		return p.addr, nil
	}
	if bindAddr == "" {
		bindAddr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return "", fmt.Errorf("failed to bind local proxy on %s: %w", bindAddr, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	p.listener = ln
	p.addr = ln.Addr().String()
	p.running = true
	p.cancel = cancel

	go p.serve(ctx, ln)
	return p.addr, nil
}

func (p *LocalProxy) Stop() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.running {
		return nil
	}
	if p.cancel != nil {
		p.cancel()
	}
	err := p.listener.Close()
	p.listener = nil
	p.addr = ""
	p.running = false
	return err
}

func (p *LocalProxy) Addr() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.addr
}

func (p *LocalProxy) Stats() (rx uint64, tx uint64) {
	return p.rxBytes.Load(), p.txBytes.Load()
}

func (p *LocalProxy) serve(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go p.handleConn(ctx, conn)
	}
}

func (p *LocalProxy) handleConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	ctx = context.WithValue(ctx, appContextKey{}, detectClientApp(client.LocalAddr(), client.RemoteAddr()))
	br := bufio.NewReader(client)
	peek, err := br.Peek(1)
	if err != nil || len(peek) == 0 {
		return
	}
	if peek[0] == 0x05 {
		p.handleSOCKS5(ctx, client, br)
		return
	}
	p.handleHTTPConnect(ctx, client, br)
}

func (p *LocalProxy) handleSOCKS5(ctx context.Context, client net.Conn, br *bufio.Reader) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(br, header); err != nil {
		return
	}
	nMethods := int(header[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// No-auth (0x00) on localhost authenticated IPC-controlled proxy
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		return
	}
	if req[1] != 0x01 { // CONNECT only
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch req[3] {
	case 0x01: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03: // Domain
		l := make([]byte, 1)
		if _, err := io.ReadFull(br, l); err != nil {
			return
		}
		dom := make([]byte, int(l[0]))
		if _, err := io.ReadFull(br, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04: // IPv6
		ip := make([]byte, 16)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		_, _ = client.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(br, portBytes); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBytes)
	target := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	upstream, err := p.dialUpstream(ctx, target)
	if err != nil {
		_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	p.relay(client, br, upstream)
}

func (p *LocalProxy) handleHTTPConnect(ctx context.Context, client net.Conn, br *bufio.Reader) {
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	parts := strings.Fields(strings.TrimSpace(line))
	if len(parts) < 2 {
		_, _ = client.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		return
	}

	method := strings.ToUpper(parts[0])
	if method == "CONNECT" {
		for {
			hdr, err := br.ReadString('\n')
			if err != nil || hdr == "\r\n" || hdr == "\n" {
				break
			}
		}
		upstream, err := p.dialUpstream(ctx, parts[1])
		if err != nil {
			_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			return
		}
		defer upstream.Close()
		if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			return
		}
		p.relay(client, br, upstream)
		return
	}

	// Support plain HTTP requests (GET/POST/etc.) sent via Windows System Proxy.
	rawURL := parts[1]
	targetHost := ""
	pathPart := rawURL
	if rest, ok := strings.CutPrefix(rawURL, "http://"); ok {
		if idx := strings.IndexByte(rest, '/'); idx >= 0 {
			targetHost = rest[:idx]
			pathPart = rest[idx:]
		} else {
			targetHost = rest
			pathPart = "/"
		}
	}
	var headers []string
	for {
		hdr, err := br.ReadString('\n')
		if err != nil || hdr == "\r\n" || hdr == "\n" {
			break
		}
		trimmed := strings.TrimRight(hdr, "\r\n")
		if strings.HasPrefix(strings.ToLower(trimmed), "proxy-connection:") {
			continue
		}
		if targetHost == "" && strings.HasPrefix(strings.ToLower(trimmed), "host:") {
			targetHost = strings.TrimSpace(trimmed[5:])
		}
		headers = append(headers, trimmed)
	}
	if targetHost == "" {
		_, _ = client.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		return
	}
	if !strings.Contains(targetHost, ":") {
		targetHost = net.JoinHostPort(targetHost, "80")
	}
	upstream, err := p.dialUpstream(ctx, targetHost)
	if err != nil {
		_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer upstream.Close()

	proto := "HTTP/1.1"
	if len(parts) >= 3 {
		proto = parts[2]
	}
	reqHead := fmt.Sprintf("%s %s %s\r\n%s\r\n\r\n", parts[0], pathPart, proto, strings.Join(headers, "\r\n"))
	if _, err := upstream.Write([]byte(reqHead)); err != nil {
		return
	}
	p.txBytes.Add(uint64(len(reqHead)))
	p.relay(client, br, upstream)
}

type countingWriter struct {
	w       io.Writer
	counter *atomic.Uint64
}

func (cw *countingWriter) Write(b []byte) (int, error) {
	n, err := cw.w.Write(b)
	if n > 0 {
		cw.counter.Add(uint64(n))
	}
	return n, err
}

// copyClientToUpstream relays the local client stream to the tunnel. The
// upstream is always an s-N stream (SCTP inside DTLS): there is no TCP urgent
// byte or segment to shape, and the legacy DPI-evasion vectors are gone, so
// the bytes are relayed untouched.
func (p *LocalProxy) copyClientToUpstream(upstream net.Conn, br *bufio.Reader) error {
	_, err := io.Copy(&countingWriter{w: upstream, counter: &p.txBytes}, br)
	return err
}

func (p *LocalProxy) relay(client net.Conn, br *bufio.Reader, upstream net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		// Client -> upstream. EOF on the client's write side is a half-close:
		// it becomes CLOSE on the s-N stream (TCP FIN at the target) and the
		// target's remaining bytes still come back. A write error aborts the
		// stream with RESET instead.
		if err := p.copyClientToUpstream(upstream, br); err != nil {
			if r, ok := upstream.(interface{ Reset() error }); ok {
				_ = r.Reset()
				return
			}
		}
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		// Upstream -> client. When the target closes (EOF, e.g. a response
		// without Content-Length), half-close the client connection so the
		// client sees the end of the body instead of waiting for the other
		// direction to finish first.
		_, _ = io.Copy(&countingWriter{w: client, counter: &p.rxBytes}, upstream)
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}
