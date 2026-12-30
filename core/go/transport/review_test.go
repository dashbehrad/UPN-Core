package transport

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestPlainHTTPIsNotRelayedToTheFirstHost covers H16: a client that keeps its
// proxy connection open and sends a second plain HTTP request for another
// host must not have it delivered to the first host. With the fix the proxy
// forwards each request with Connection: close and closes the client
// connection afterwards, so the second request never reaches host A.
func TestPlainHTTPIsNotRelayedToTheFirstHost(t *testing.T) {
	var mu sync.Mutex
	var seenA []string
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenA = append(seenA, r.Method+" "+r.RequestURI+" host="+r.Host+" auth="+r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = io.WriteString(w, "from-A")
	}))
	defer a.Close()
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "from-B")
	}))
	defer b.Close()
	targetA := strings.TrimPrefix(a.URL, "http://")
	targetB := strings.TrimPrefix(b.URL, "http://")

	p := startSessionProxy(t, newFakeSession())
	c := dialProxy(t, p.Addr())
	if _, err := fmt.Fprintf(c, "GET http://%s/a HTTP/1.1\r\nHost: %s\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: Basic c2VjcmV0\r\n\r\n", targetA, targetA); err != nil {
		t.Fatalf("write first request: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	first, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read first response: %v", err)
	}
	if !strings.HasSuffix(string(first), "from-A") {
		t.Fatalf("first response = %q, want body from-A", first)
	}
	if !strings.Contains(strings.ToLower(string(first)), "connection: close") {
		t.Errorf("response to a plain HTTP request should carry Connection: close, got %q", first)
	}
	// The proxy must have closed the client connection after the exchange.
	if _, err := fmt.Fprintf(c, "GET http://%s/secret HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer leaked-token\r\n\r\n", targetB, targetB); err == nil {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		extra, _ := io.ReadAll(c)
		if strings.Contains(string(extra), "from-A") || strings.Contains(string(extra), "secret") {
			t.Fatalf("second request on the same connection was answered by host A: %q", extra)
		}
		if len(extra) > 0 && !strings.Contains(string(extra), "from-B") {
			t.Fatalf("unexpected bytes after first response: %q", extra)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seenA) != 1 {
		t.Fatalf("host A saw %d requests (%v), want 1", len(seenA), seenA)
	}
	if strings.Contains(seenA[0], "secret") || strings.Contains(seenA[0], "leaked-token") {
		t.Fatalf("host A received the second request: %q", seenA[0])
	}
	if strings.Contains(seenA[0], "c2VjcmV0") {
		t.Errorf("Proxy-Authorization must not be forwarded to the origin: %q", seenA[0])
	}
}

// TestPlainHTTPRejectsNonHTTPURL: a plain request line without an absolute
// http:// URL has no host to route by and must be refused, not relayed to a
// stale upstream.
func TestPlainHTTPRejectsNonHTTPURL(t *testing.T) {
	p := startSessionProxy(t, newFakeSession())
	c := dialProxy(t, p.Addr())
	if _, err := fmt.Fprintf(c, "GET /relative HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	resp, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !strings.HasPrefix(string(resp), "HTTP/1.1 400 ") {
		t.Fatalf("response = %q, want 400", resp)
	}
}

// TestOversizedHeaderLinesAreRejected covers L5: an unterminated or huge
// header line from a local client is bounded and answered with 431 instead of
// making the proxy read and buffer without limit.
func TestOversizedHeaderLinesAreRejected(t *testing.T) {
	p := startSessionProxy(t, newFakeSession())
	big := strings.Repeat("a", 128<<10)
	for _, tc := range []struct {
		name string
		req  string
	}{
		{"plain HTTP", "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX-Big: " + big + "\r\n\r\n"},
		{"CONNECT", "CONNECT example.com:443 HTTP/1.1\r\nX-Big: " + big + "\r\n\r\n"},
		{"request line", "GET http://example.com/" + big + " HTTP/1.1\r\n\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := dialProxy(t, p.Addr())
			go func() { _, _ = io.WriteString(c, tc.req) }()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			resp, err := io.ReadAll(c)
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			if !strings.HasPrefix(string(resp), "HTTP/1.1 431 ") {
				t.Fatalf("response = %q, want 431 Request Header Fields Too Large", resp)
			}
		})
	}
	// And the proxy still serves normal requests afterwards.
	c := dialProxy(t, p.Addr())
	if _, err := fmt.Fprintf(c, "GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	resp, _ := io.ReadAll(c)
	if !strings.HasPrefix(string(resp), "HTTP/1.1 502 ") {
		t.Fatalf("response after oversized requests = %q, want 502 for the unreachable target", resp)
	}
}

// TestReadLineLimit checks the bounded reader directly.
func TestReadLineLimit(t *testing.T) {
	br := newTestReader("short\r\n" + strings.Repeat("x", 100) + "\n")
	line, err := readLine(br, 32)
	if err != nil || line != "short\r\n" {
		t.Fatalf("readLine = (%q, %v), want short line", line, err)
	}
	if _, err := readLine(br, 32); err != errLineTooLong {
		t.Fatalf("readLine over the limit = %v, want errLineTooLong", err)
	}
}

func newTestReader(s string) *bufio.Reader { return bufio.NewReader(strings.NewReader(s)) }
