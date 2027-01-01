package desync

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// TestTLS opens a TCP connection to host:port with dial (the DialContext of a
// desync.Dialer built from cfg) and performs a real TLS handshake, verifying
// the server certificate against the system roots with ServerName=host. It is
// the shared backend of the "Test" button of the desktop IPC server
// (test_desync) and of the Android bridge (mobile.TestDesync).
//
// The returned rttMs is the time from the dial to the completed handshake in
// milliseconds, rounded and at least 1. ctx bounds the dial and the handshake.
func TestTLS(ctx context.Context, cfg Config, dial func(ctx context.Context, network, address string) (net.Conn, error), host string, port int) (rttMs int, err error) {
	return TestTLSWithConfig(ctx, cfg, dial, host, port, nil)
}

// TestTLSWithConfig is TestTLS with an optional TLS client configuration. A
// nil tlsCfg is the production configuration: ServerName=host, certificates
// verified against the system roots. Only tests pass a non-nil tlsCfg (to
// trust a local listener with a self-signed certificate); every production
// caller leaves it nil, so the server certificate is always verified.
func TestTLSWithConfig(ctx context.Context, cfg Config, dial func(ctx context.Context, network, address string) (net.Conn, error), host string, port int, tlsCfg *tls.Config) (rttMs int, err error) {
	if dial == nil {
		return 0, errors.New("desync: test: no dialer")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return 0, errors.New("desync: test: empty host")
	}
	if port < 1 || port > 65535 {
		return 0, fmt.Errorf("desync: test: invalid port %d", port)
	}
	cfg = cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return 0, fmt.Errorf("desync: test: invalid config: %w", err)
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	start := time.Now()
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	var tc *tls.Config
	if tlsCfg != nil {
		c := tlsCfg.Clone()
		if c.ServerName == "" {
			c.ServerName = host
		}
		tc = c
	} else {
		tc = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	}
	tlsConn := tls.Client(conn, tc)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return 0, err
	}
	ms := int((time.Since(start) + time.Millisecond/2) / time.Millisecond)
	if ms < 1 {
		ms = 1
	}
	return ms, nil
}
