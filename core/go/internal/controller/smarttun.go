package controller

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/netmemory"
	"github.com/upn-network/upn/core/go/internal/smarttun"
	"github.com/upn-network/upn/core/go/internal/transportiface"
	"github.com/upn-network/upn/core/go/internal/webrtc"
)

// StageTUNFailed is reported when the TUN adapter a connection needs cannot be
// activated and there is no system-proxy fallback (kept for compatibility
// with the stage names the UIs know).
const StageTUNFailed = "tun_failed"

// defaultConnectionMode is the connection mode used when the user has not
// chosen one. Smart TUN (WebRTC TUN to the user's own server with the DTLS
// handshake reshaped) is the default on Windows and Android; plain TUN stays
// the default elsewhere.
func defaultConnectionMode(goos string) ConnectionMode {
	switch goos {
	case "windows", "android":
		return ModeSmartTun
	default:
		return ModeTUN
	}
}

// SmartTunConfig returns the Smart TUN configuration (strategy, handshake MTU,
// fake TTL, junk count) used by the next Smart TUN connection. It is never
// invalid: a zero or invalid stored configuration falls back to
// smarttun.DefaultConfigForGOOS.
func (c *Controller) SmartTunConfig() smarttun.Config {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.smartTunCfg
}

// SetSmartTunConfig validates and stores the Smart TUN configuration, in
// memory and in the endpoint memory file so it survives a restart. Like
// SetMode it is refused while a connection is active or being set up: the
// running session keeps the settings it started with.
func (c *Controller) SetSmartTunConfig(cfg smarttun.Config) error {
	// An unknown strategy is rejected instead of silently replaced by the
	// default; the numeric fields are clamped into range by Normalize.
	raw := cfg
	raw.Strategy = smarttun.Strategy(strings.ToLower(strings.TrimSpace(string(cfg.Strategy))))
	if err := (smarttun.Config{Strategy: raw.Strategy}).Validate(); err != nil {
		return err
	}
	norm := raw.Normalize()
	if err := norm.Validate(); err != nil {
		return err
	}
	c.mu.Lock()
	if isBusyState(c.state) {
		c.mu.Unlock()
		return fmt.Errorf("cannot change smart tun settings while %s; disconnect first", c.state)
	}
	c.smartTunCfg = norm
	memory := c.memory
	c.mu.Unlock()
	if memory != nil {
		stored := norm
		if err := memory.SetSmartTun(&stored); err != nil {
			log.Printf("controller: saving smart tun settings: %v", err)
		}
	}
	return nil
}

// transportForDial returns the transport a connect attempt should use: a copy
// of the WebRTC transport with the endpoint memory, the endpoint lock, the
// ClientHello profile and (in Smart TUN mode) the Smart TUN settings attached,
// so the per-network learning and the handshake shaping apply to every dial.
func (c *Controller) transportForDial() transportiface.Transport {
	c.mu.RLock()
	tr := c.webrtcTransport
	mem := c.memory
	lock := c.endpointLock
	hello := c.clientHello
	smartMode := c.mode == ModeSmartTun
	smartCfg := c.smartTunCfg.Normalize()
	c.mu.RUnlock()
	var smart *smarttun.Config
	if smartMode {
		smart = &smartCfg
	}
	return c.transportCopyWith(tr, mem, lock, hello, smart)
}

// transportCopyWith returns a copy of tr with the given settings attached. A
// transport that is not a *webrtc.Transport (tests, lab fakes) is returned as
// it is.
func (c *Controller) transportCopyWith(tr transportiface.Transport, mem *netmemory.Memory, lock, hello string, smart *smarttun.Config) transportiface.Transport {
	if tr == nil {
		return nil
	}
	if wt, ok := tr.(*webrtc.Transport); ok {
		cp := *wt
		cp.Memory = mem
		if lock != "" {
			cp.EndpointLock = lock
		}
		if hello != "" {
			cp.ClientHelloProfile = hello
		}
		cp.SmartTun = smart
		return &cp
	}
	return tr
}

// SmartTunTestResult is the outcome of TestSmartTun: a real Smart TUN WebRTC
// handshake to the active profile's server with the given settings.
type SmartTunTestResult struct {
	OK     bool   `json:"ok"`
	RTTMs  int64  `json:"rtt_ms"`
	Stage  string `json:"stage,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// TestSmartTun is the backend of the "Test" button of the Smart TUN settings:
// it dials the active profile's server with the given Smart TUN configuration
// (nil uses the stored one), proves the data plane with the in-tunnel probe
// and closes the test session again. No TUN adapter is touched and the
// controller state is not changed. Every failure is reported in the result,
// never as an error.
func (c *Controller) TestSmartTun(ctx context.Context, cfg *smarttun.Config) SmartTunTestResult {
	eff := c.SmartTunConfig()
	if cfg != nil {
		eff = cfg.Normalize()
	}
	if err := eff.Validate(); err != nil {
		return SmartTunTestResult{OK: false, Stage: "config", Detail: err.Error()}
	}
	p, ok := c.profiles.GetActive()
	if !ok {
		return SmartTunTestResult{OK: false, Stage: StageProfileInvalid, Detail: "no active profile selected"}
	}
	if p.WebRTC == nil {
		return SmartTunTestResult{OK: false, Stage: StageProfileInvalid, Detail: config.LegacyProfileMessage}
	}
	if err := config.ValidateProfile(&p); err != nil {
		return SmartTunTestResult{OK: false, Stage: StageProfileInvalid, Detail: err.Error()}
	}
	c.mu.RLock()
	tr := c.webrtcTransport
	mem := c.memory
	lock := c.endpointLock
	hello := c.clientHello
	c.mu.RUnlock()
	tr = c.transportCopyWith(tr, mem, lock, hello, &eff)
	if tr == nil {
		tr = webrtc.NewTransport()
	}
	scfg := transportiface.SessionConfig{
		ClientID:  p.ClientCredentials.ClientID,
		AuthToken: p.ClientCredentials.AuthToken,
		MTU:       int(p.MTU),
		Slot:      c.pickInitialSlot(),
	}
	for _, ep := range p.WebRTC.Endpoints {
		scfg.Endpoints = append(scfg.Endpoints, transportiface.Endpoint{
			Address:     ep.Address,
			Port:        ep.Port,
			Fingerprint: ep.DTLSFingerprint,
		})
	}
	started := time.Now()
	sess, err := tr.Connect(ctx, scfg)
	if err != nil {
		stage := StageSessionFailed
		if ctx.Err() != nil {
			stage = "timeout"
		}
		return SmartTunTestResult{OK: false, RTTMs: time.Since(started).Milliseconds(), Stage: stage, Detail: err.Error()}
	}
	defer func() { _ = sess.Close() }()
	handshake := time.Since(started)
	probeCtx, cancel := context.WithTimeout(ctx, c.getProbeTimeout())
	res, perr := sess.Probe(probeCtx)
	cancel()
	ms := handshake.Milliseconds()
	if ms < 1 {
		ms = 1
	}
	if perr != nil {
		return SmartTunTestResult{OK: false, RTTMs: ms, Stage: StageProbeFailed, Detail: perr.Error()}
	}
	info := sess.Info()
	return SmartTunTestResult{
		OK:    true,
		RTTMs: ms,
		Stage: transportiface.StageDataPlaneOperational,
		Detail: fmt.Sprintf("smart tun handshake ok: strategy=%s handshake_mtu=%d endpoint=%s probe_rtt=%.1fms",
			eff.Strategy, eff.HandshakeMTU, info.Endpoint, res.RTTMs),
	}
}
