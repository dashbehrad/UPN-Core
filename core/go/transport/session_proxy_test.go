package transport

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/transportiface"
)

// tcpStream is a transportiface.Stream backed by a TCP connection to the
// target: CloseWrite is a TCP half-close, Reset aborts the connection.
type tcpStream struct {
	*net.TCPConn
	reset atomic.Bool
}

func (s *tcpStream) Reset() error {
	s.reset.Store(true)
	_ = s.TCPConn.SetLinger(0)
	return s.TCPConn.Close()
}

// fakeSession is a transportiface.Session whose OpenStream dials the target
// over plain TCP (what the server's StreamDialer does on the other side).
type fakeSession struct {
	opened  atomic.Int32
	failed  atomic.Int32
	mu      sync.Mutex
	streams []*tcpStream
	dialErr error
	done    chan struct{}
	closed  atomic.Bool
}

func newFakeSession() *fakeSession { return &fakeSession{done: make(chan struct{})} }

func (f *fakeSession) Tun() transportiface.PacketChannel { return nopTun{} }

type nopTun struct{}

func (nopTun) Send([]byte) error     { return nil }
func (nopTun) OnPacket(func([]byte)) {}

func (f *fakeSession) OpenStream(ctx context.Context, target string) (transportiface.Stream, error) {
	if f.dialErr != nil {
		f.failed.Add(1)
		return nil, f.dialErr
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		f.failed.Add(1)
		return nil, err
	}
	st := &tcpStream{TCPConn: c.(*net.TCPConn)}
	f.mu.Lock()
	f.streams = append(f.streams, st)
	f.mu.Unlock()
	f.opened.Add(1)
	return st, nil
}

func (f *fakeSession) Resolve(context.Context, string, uint16) ([]net.IP, error) {
	return nil, errors.New("not used")
}
func (f *fakeSession) Probe(context.Context) (transportiface.ProbeResult, error) {
	return transportiface.ProbeResult{}, nil
}
func (f *fakeSession) Ping(context.Context) (time.Duration, error) { return 0, nil }
func (f *fakeSession) Info() transportiface.SessionInfo {
	return transportiface.SessionInfo{SessionID: "fake", VPNIP: "10.88.0.10"}
}
func (f *fakeSession) Stats() transportiface.Stats { return transportiface.Stats{} }
func (f *fakeSession) Done() <-chan struct{}       { return f.done }
func (f *fakeSession) Close() error {
	if f.closed.CompareAndSwap(false, true) {
		close(f.done)
	}
	return nil
}

func startSessionProxy(t *testing.T, s transportiface.Session) *LocalProxy {
	t.Helper()
	p := NewLocalProxy()
	p.SetSession(s)
	addr, err := p.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy start: %v", err)
	}
	t.Cleanup(func() { _ = p.Stop() })
	p.addr = addr
	return p
}

func dialProxy(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func socks5Dial(t *testing.T, proxyAddr, target string) net.Conn {
	t.Helper()
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatal(err)
	}
	ip := net.ParseIP(host).To4()
	if ip == nil {
		t.Fatalf("need IPv4 target, got %q", host)
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		t.Fatal(err)
	}
	c := dialProxy(t, proxyAddr)
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	g := make([]byte, 2)
	if _, err := io.ReadFull(c, g); err != nil || g[1] != 0 {
		t.Fatalf("greeting: %v %v", g, err)
	}
	req := append([]byte{5, 1, 0, 1}, ip...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 10)
	if _, err := io.ReadFull(c, head); err != nil || head[1] != 0 {
		t.Fatalf("socks5 reply: %v err=%v", head, err)
	}
	_ = c.SetDeadline(time.Time{})
	return c
}

func httpConnectDial(t *testing.T, proxyAddr, target string) net.Conn {
	t.Helper()
	c := dialProxy(t, proxyAddr)
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, " 200 ") {
		t.Fatalf("CONNECT reply %q err=%v", line, err)
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if l == "\r\n" {
			break
		}
	}
	_ = c.SetDeadline(time.Time{})
	return &prefixedConn{Conn: c, r: br}
}

type prefixedConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *prefixedConn) Read(b []byte) (int, error) { return p.r.Read(b) }

func httpBody(t *testing.T, conn net.Conn, host string) string {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host); err != nil {
		t.Fatalf("GET: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("response: %v", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("body: %v", err)
	}
	return string(b)
}

func TestLocalProxySOCKS5HTTPConnectAndPlainHTTPOnSessionStreams(t *testing.T) {
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("via session stream"))
	}))
	defer hs.Close()
	target := strings.TrimPrefix(hs.URL, "http://")

	fs := newFakeSession()
	p := startSessionProxy(t, fs)

	if body := httpBody(t, socks5Dial(t, p.addr, target), target); body != "via session stream" {
		t.Fatalf("socks5 body = %q", body)
	}
	if body := httpBody(t, httpConnectDial(t, p.addr, target), target); body != "via session stream" {
		t.Fatalf("CONNECT body = %q", body)
	}

	// Plain HTTP proxy request (absolute-form GET) on the same session.
	c := dialProxy(t, p.addr)
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := fmt.Fprintf(c, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target, target); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("plain http response: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(b) != "via session stream" {
		t.Fatalf("plain http body = %q", b)
	}

	if got := fs.opened.Load(); got != 3 {
		t.Fatalf("OpenStream calls = %d, want 3", got)
	}
	if fs.failed.Load() != 0 {
		t.Fatalf("failed opens = %d", fs.failed.Load())
	}
	// The proxy counts the relayed bytes of every stream.
	deadline := time.Now().Add(3 * time.Second)
	for {
		rx, tx := p.Stats()
		if rx > 0 && tx > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("proxy stats never counted bytes: rx=%d tx=%d", rx, tx)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func rawServer(t *testing.T, fn func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				fn(conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// TestLocalProxyForwardsUpstreamCloseWithoutContentLength: target writes a
// response with no Content-Length and closes; the proxy must half-close the
// client connection so the client's read to EOF completes.
func TestLocalProxyForwardsUpstreamCloseWithoutContentLength(t *testing.T) {
	const body = "no content-length body"
	target := rawServer(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if line == "\r\n" {
				break
			}
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\n\r\n" + body))
	})
	fs := newFakeSession()
	p := startSessionProxy(t, fs)
	conn := socks5Dial(t, p.addr, target)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", target); err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read to EOF: %v (%q)", err, raw)
	}
	if !strings.HasSuffix(string(raw), body) {
		t.Fatalf("response = %q", raw)
	}
}

// TestLocalProxyForwardsClientHalfClose: the client sends FIN after the
// request; the target answers only after it sees EOF. The proxy must pass the
// half-close on as the stream's CloseWrite and still deliver the reply.
func TestLocalProxyForwardsClientHalfClose(t *testing.T) {
	const body = "answered after half-close"
	target := rawServer(t, func(c net.Conn) {
		req, err := io.ReadAll(c)
		if err != nil || !strings.HasPrefix(string(req), "GET ") {
			return
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: " + fmt.Sprint(len(body)) + "\r\n\r\n" + body))
	})
	fs := newFakeSession()
	p := startSessionProxy(t, fs)
	conn := socks5Dial(t, p.addr, target)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", target); err != nil {
		t.Fatal(err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if !strings.HasSuffix(string(raw), body) {
		t.Fatalf("response = %q", raw)
	}
}

// TestLocalProxyStreamOpenFailureIsReported: when the session cannot open a
// stream the SOCKS5 client gets a failure reply, not a silent hang.
func TestLocalProxyStreamOpenFailureIsReported(t *testing.T) {
	fs := newFakeSession()
	fs.dialErr = errors.New("stream refused by policy")
	p := startSessionProxy(t, fs)
	c := dialProxy(t, p.addr)
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	g := make([]byte, 2)
	if _, err := io.ReadFull(c, g); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0x50, 0x00}); err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 10)
	if _, err := io.ReadFull(c, head); err != nil {
		t.Fatalf("socks5 failure reply: %v", err)
	}
	if head[1] == 0 {
		t.Fatalf("SOCKS5 succeeded despite stream open failure: %v", head)
	}
	if fs.failed.Load() != 1 {
		t.Fatalf("failed opens = %d, want 1", fs.failed.Load())
	}
}

// TestLocalProxyWithoutSessionRefuses: WebRTC is the only upstream since M8.
// With no session installed the proxy must refuse the request with a SOCKS5
// failure reply instead of silently dialing the target directly.
func TestLocalProxyWithoutSessionRefuses(t *testing.T) {
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("direct"))
	}))
	defer hs.Close()
	target := strings.TrimPrefix(hs.URL, "http://")
	p := NewLocalProxy()
	addr, err := p.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Stop() })
	c := dialProxy(t, addr)
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	g := make([]byte, 2)
	if _, err := io.ReadFull(c, g); err != nil {
		t.Fatal(err)
	}
	host, portStr, _ := net.SplitHostPort(target)
	port, _ := strconv.Atoi(portStr)
	req := []byte{5, 1, 0, 1}
	req = append(req, net.ParseIP(host).To4()...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 10)
	if _, err := io.ReadFull(c, head); err != nil {
		t.Fatalf("socks5 failure reply: %v", err)
	}
	if head[1] == 0 {
		t.Fatalf("SOCKS5 succeeded without a session: %v", head)
	}
}
