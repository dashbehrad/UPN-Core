package ipc

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/desync"
)

// TestIPCTestDesync covers the test_desync operation: a real TLS handshake
// through the Desync dialer with the controller's settings, the certificate
// verification of the production path, the test hook that trusts a local
// self-signed listener, invalid ports and an unreachable port.
func TestIPCTestDesync(t *testing.T) {
	c, _ := newIPCClient(t)

	// Mode off: the local handshake below is a plain TLS client, so the
	// ClientHello reaches the local listener untouched.
	var cfg desync.Config
	c.doOK("set_desync", map[string]any{"mode": "off"}, &cfg)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	host, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split listener address: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse listener port: %v", err)
	}

	call := func(payload map[string]any) testDesyncResult {
		t.Helper()
		var res testDesyncResult
		c.doOK("test_desync", payload, &res)
		return res
	}

	// Production path: the self-signed certificate of the test server is
	// rejected and the failure is reported as ok=false with a detail.
	res := call(map[string]any{"host": host, "port": port, "timeout_ms": 5000})
	if res.OK {
		t.Fatalf("test_desync with self-signed server = %+v, want ok=false", res)
	}
	if !strings.Contains(strings.ToLower(res.Detail), "certificate") {
		t.Fatalf("test_desync detail = %q, want a certificate error", res.Detail)
	}

	// With the test hook trusting the local certificate the same handshake
	// succeeds and reports a round trip time.
	prev := testDesyncTLSConfig
	testDesyncTLSConfig = func(string) *tls.Config { return &tls.Config{InsecureSkipVerify: true} }
	defer func() { testDesyncTLSConfig = prev }()
	res = call(map[string]any{"host": host, "port": port, "timeout_ms": 5000})
	if !res.OK {
		t.Fatalf("test_desync with test hook = %+v, want ok=true", res)
	}
	if res.RTTMs < 1 {
		t.Fatalf("test_desync rtt_ms = %d, want >= 1", res.RTTMs)
	}
	if res.Detail == "" {
		t.Fatal("test_desync detail is empty on success")
	}
	testDesyncTLSConfig = prev

	// An out of range port is reported as ok=false, not as an IPC error.
	res = call(map[string]any{"host": host, "port": 70000})
	if res.OK || res.Detail == "" {
		t.Fatalf("test_desync with port 70000 = %+v, want ok=false with detail", res)
	}

	// An unreachable port fails within the timeout instead of hanging.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	start := time.Now()
	res = call(map[string]any{"host": "127.0.0.1", "port": closedPort, "timeout_ms": 1500})
	elapsed := time.Since(start)
	if res.OK || res.Detail == "" {
		t.Fatalf("test_desync with closed port = %+v, want ok=false with detail", res)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("test_desync with closed port took %v, want a fast failure", elapsed)
	}
}
