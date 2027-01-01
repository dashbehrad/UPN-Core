package ipc

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/upn-network/upn/core/go/internal/desync"
)

// testDesyncTLSConfig is a test hook: when non-nil it supplies the TLS client
// configuration of the test_desync operation. It is nil in production, where
// desync.TestTLS verifies the server certificate against the system roots with
// ServerName=host.
var testDesyncTLSConfig func(host string) *tls.Config

// testDesyncResult is the result of the test_desync operation: the outcome of
// a real TLS handshake through the Desync dialer with the controller's current
// Desync configuration.
type testDesyncResult struct {
	OK     bool   `json:"ok"`
	RTTMs  int    `json:"rtt_ms"`
	Detail string `json:"detail"`
}

// testDesync is the backend of the "Test" button of the desktop UI: it opens a
// TCP connection to host:port with the controller's current Desync settings
// (desync.Dialer, so the ClientHello is sent with the configured strategy) and
// performs a real TLS handshake with ServerName=host, verifying the server
// certificate. host, port and timeout_ms default to www.google.com, 443 and
// 5000 ms; the timeout is clamped to 1000..15000 ms. Every failure, including
// malformed input, is reported as ok=false with a detail, never as an IPC
// error.
func (s *Server) testDesync(payload json.RawMessage) testDesyncResult {
	var p struct {
		Host      string `json:"host"`
		Port      int    `json:"port"`
		TimeoutMs int    `json:"timeout_ms"`
	}
	if len(payload) > 0 {
		if err := json.Unmarshal(payload, &p); err != nil {
			return testDesyncResult{OK: false, Detail: err.Error()}
		}
	}
	host := strings.TrimSpace(p.Host)
	if host == "" {
		host = "www.google.com"
	}
	port := p.Port
	if port == 0 {
		port = 443
	}
	if port < 1 || port > 65535 {
		return testDesyncResult{OK: false, Detail: fmt.Sprintf("invalid port %d", port)}
	}
	timeoutMs := p.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	if timeoutMs < 1000 {
		timeoutMs = 1000
	}
	if timeoutMs > 15000 {
		timeoutMs = 15000
	}

	cfg := s.ctrl.DesyncConfig()
	timeout := time.Duration(timeoutMs) * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	dialer := &desync.Dialer{
		Config: cfg,
		Dialer: &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second},
	}
	var tlsCfg *tls.Config
	if testDesyncTLSConfig != nil {
		tlsCfg = testDesyncTLSConfig(host)
	}
	// A hostname is resolved with the DNS server of the Desync settings (the
	// test socket is unprotected and does not follow the system resolver);
	// the handshake still uses the hostname as ServerName.
	addr, err := desync.ResolveHost(ctx, cfg.DNS, host)
	if err != nil {
		return testDesyncResult{OK: false, Detail: err.Error()}
	}
	target := net.JoinHostPort(addr.String(), strconv.Itoa(port))
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, target)
	}
	rtt, err := desync.TestTLSWithConfig(ctx, cfg, dial, host, port, tlsCfg)
	if err != nil {
		return testDesyncResult{OK: false, Detail: err.Error()}
	}
	return testDesyncResult{OK: true, RTTMs: rtt, Detail: "tls handshake ok"}
}
