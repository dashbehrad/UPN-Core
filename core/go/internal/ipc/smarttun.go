package ipc

import (
	"context"
	"time"

	"github.com/upn-network/upn/core/go/internal/smarttun"
)

const (
	defaultSmartTunTestTimeout = 5 * time.Second
	minSmartTunTestTimeout     = 1 * time.Second
	maxSmartTunTestTimeout     = 15 * time.Second
)

// smartTunTestPayload is the optional payload of the test_smarttun operation:
// a candidate configuration (flat fields of smarttun.Config, or nested under
// "config") and a timeout. Without a configuration the stored one is tested.
type smartTunTestPayload struct {
	Config    *smarttun.Config `json:"config"`
	TimeoutMs int              `json:"timeout_ms"`
	// Flat form: the same fields as smarttun.Config at the top level.
	Strategy     *string `json:"strategy"`
	HandshakeMTU *int    `json:"handshake_mtu"`
	FakeTTL      *int    `json:"fake_ttl"`
	JunkCount    *int    `json:"junk_count"`
}

// testSmartTun is the backend of the "Test" button of the Smart TUN settings:
// a real Smart TUN WebRTC handshake to the active profile's server with the
// candidate (or stored) settings. The outcome, including every failure, is
// reported in the result, never as an error.
func (s *Server) testSmartTun(p smartTunTestPayload) any {
	var cfg *smarttun.Config
	if p.Config != nil {
		c := *p.Config
		cfg = &c
	} else if p.Strategy != nil || p.HandshakeMTU != nil || p.FakeTTL != nil || p.JunkCount != nil {
		c := s.ctrl.SmartTunConfig()
		if p.Strategy != nil {
			c.Strategy = smarttun.Strategy(*p.Strategy)
		}
		if p.HandshakeMTU != nil {
			c.HandshakeMTU = *p.HandshakeMTU
		}
		if p.FakeTTL != nil {
			c.FakeTTL = *p.FakeTTL
		}
		if p.JunkCount != nil {
			c.JunkCount = *p.JunkCount
		}
		cfg = &c
	}
	timeout := defaultSmartTunTestTimeout
	if p.TimeoutMs > 0 {
		timeout = time.Duration(p.TimeoutMs) * time.Millisecond
	}
	if timeout < minSmartTunTestTimeout {
		timeout = minSmartTunTestTimeout
	}
	if timeout > maxSmartTunTestTimeout {
		timeout = maxSmartTunTestTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return s.ctrl.TestSmartTun(ctx, cfg)
}
