package desync

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// tlsTestServer starts a local TLS listener with a self-signed certificate
// (httptest) and returns its host and port.
func tlsTestServer(t *testing.T) (host string, port int) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	host, p, err := splitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("listener address %q: %v", srv.Listener.Addr(), err)
	}
	return host, p
}

func splitHostPort(addr string) (string, int, error) {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return "", 0, errors.New("no port")
	}
	p, err := strconv.Atoi(addr[i+1:])
	if err != nil {
		return "", 0, err
	}
	return addr[:i], p, nil
}

// TestTestTLSVerifiesCertificates: the production path verifies the server
// certificate, so the self-signed test listener is rejected; with the test
// hook (a tls.Config that trusts it) the handshake succeeds and an RTT is
// reported.
func TestTestTLSVerifiesCertificates(t *testing.T) {
	host, port := tlsTestServer(t)
	dialer := NewDialer(DefaultConfig())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := TestTLS(ctx, DefaultConfig(), dialer.DialContext, host, port); err == nil {
		t.Fatal("TestTLS accepted a self-signed certificate, want a verification error")
	} else if !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("TestTLS error = %v, want a certificate verification error", err)
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	rtt, err := TestTLSWithConfig(ctx2, DefaultConfig(), dialer.DialContext, host, port, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("TestTLSWithConfig(trusted test cert) = %v, want nil", err)
	}
	if rtt < 1 {
		t.Errorf("rttMs = %d, want at least 1", rtt)
	}
}

func TestTestTLSInvalidArguments(t *testing.T) {
	dialer := NewDialer(DefaultConfig())
	ctx := context.Background()
	if _, err := TestTLS(ctx, DefaultConfig(), nil, "example.com", 443); err == nil {
		t.Error("TestTLS with a nil dialer succeeded")
	}
	if _, err := TestTLS(ctx, DefaultConfig(), dialer.DialContext, "", 443); err == nil {
		t.Error("TestTLS with an empty host succeeded")
	}
	if _, err := TestTLS(ctx, DefaultConfig(), dialer.DialContext, "example.com", 0); err == nil {
		t.Error("TestTLS with port 0 succeeded")
	}
	if _, err := TestTLS(ctx, DefaultConfig(), dialer.DialContext, "example.com", 70000); err == nil {
		t.Error("TestTLS with port 70000 succeeded")
	}
	bad := DefaultConfig()
	bad.Mode = "bogus"
	if _, err := TestTLS(ctx, bad, dialer.DialContext, "example.com", 443); err == nil {
		t.Error("TestTLS with an invalid config succeeded")
	}
}

// TestTestTLSUnreachablePortFailsQuickly: a closed local port fails with a
// dial error within the context budget instead of hanging.
func TestTestTLSUnreachablePortFailsQuickly(t *testing.T) {
	// Take a free port and close it again.
	ln := listenLoopback(t)
	addr := ln.Addr().String()
	ln.Close()
	host, port, err := splitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	dialer := NewDialer(DefaultConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := TestTLS(ctx, DefaultConfig(), dialer.DialContext, host, port); err == nil {
		t.Fatal("TestTLS to a closed port succeeded")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("TestTLS to a closed port took %s, want it to fail within 2s", elapsed)
	}
}
