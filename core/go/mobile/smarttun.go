package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/smarttun"
	"github.com/upn-network/upn/core/go/internal/transportiface"
	"github.com/upn-network/upn/core/go/internal/webrtc"
)

// This file is the gomobile-bound entry point of the UPN 2.0 Smart TUN
// settings for the Android app. Smart TUN is the regular WebRTC TUN mode
// (Session in session.go, Config.SmartTunConfig carrying the shaping
// settings); nothing here opens a separate transport.
const (
	defaultSmartTunTestTimeout = 5 * time.Second
	minSmartTunTestTimeout     = 1 * time.Second
	maxSmartTunTestTimeout     = 15 * time.Second
)

// smartTunPlatform is the GOOS the Smart TUN defaults are resolved for: the
// Android app, where the automatic strategy is disorder.
const smartTunPlatform = "android"

// DefaultSmartTunConfigJSON returns the default Smart TUN settings as JSON
// ({"strategy":"disorder","handshake_mtu":64,"fake_ttl":4,"junk_count":0}),
// the defaults of the Android app.
func DefaultSmartTunConfigJSON() string {
	b, err := json.Marshal(smarttun.DefaultConfigForGOOS(smartTunPlatform))
	if err != nil {
		return `{"strategy":"disorder","handshake_mtu":64,"fake_ttl":4,"junk_count":0}`
	}
	return string(b)
}

// parseSmartTunConfig parses, validates and normalizes Smart TUN settings
// JSON. An empty string selects the Android defaults; an unknown strategy or
// malformed JSON is an error; numeric fields are clamped into their ranges.
func parseSmartTunConfig(configJSON string) (smarttun.Config, error) {
	raw := strings.TrimSpace(configJSON)
	if raw == "" {
		return smarttun.DefaultConfigForGOOS(smartTunPlatform), nil
	}
	var cfg smarttun.Config
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return smarttun.Config{}, fmt.Errorf("smart tun settings: %w", err)
	}
	// Validate the strategy as given: Normalize would silently replace an
	// unknown strategy with the default.
	cfg.Strategy = smarttun.Strategy(strings.ToLower(strings.TrimSpace(string(cfg.Strategy))))
	if err := (smarttun.Config{Strategy: cfg.Strategy}).Validate(); err != nil {
		return smarttun.Config{}, err
	}
	norm := cfg.Normalize()
	if err := norm.Validate(); err != nil {
		return smarttun.Config{}, err
	}
	return norm, nil
}

// NormalizeSmartTunConfigJSON validates and normalizes Smart TUN settings
// JSON: unset fields take their defaults, the strategy is trimmed and
// lower-cased, numbers are clamped into their ranges. Empty input returns the
// Android defaults. Invalid settings (malformed JSON or an unknown strategy)
// are an error naming the offending field.
func NormalizeSmartTunConfigJSON(configJSON string) (string, error) {
	cfg, err := parseSmartTunConfig(configJSON)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// smartTunTestResult is the JSON returned by TestSmartTun.
type smartTunTestResult struct {
	OK     bool   `json:"ok"`
	RTTMs  int64  `json:"rtt_ms"`
	Stage  string `json:"stage,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// TestSmartTun is the backend of the "Test" button of the Android Smart TUN
// settings: it opens a real WebRTC session to the profile's server with the
// given Smart TUN settings, proves the data plane with the in-tunnel probe and
// closes the test session again. It returns JSON
// {"ok":bool,"rtt_ms":int,"stage":string,"detail":string}. timeoutMs bounds
// the whole test (default 5000, clamped to 1000..15000). Every failure,
// including malformed settings or profile, is reported as ok=false with a
// stage and detail, never as a Go error. No TUN adapter is involved; the
// test's outer UDP socket is not protected with VpnService.protect, so call
// it while the VPN interface is down (or before connecting).
func TestSmartTun(profileJSON string, configJSON string, timeoutMs int) string {
	return testSmartTun(profileJSON, configJSON, timeoutMs, false)
}

// testSmartTun is TestSmartTun with the loopback candidate switch of the
// host tests (production always excludes loopback candidates).
func testSmartTun(profileJSON, configJSON string, timeoutMs int, includeLoopback bool) string {
	res := smartTunTestResult{}
	finish := func() string {
		b, err := json.Marshal(res)
		if err != nil {
			return `{"ok":false,"rtt_ms":0,"detail":"cannot encode result"}`
		}
		return string(b)
	}
	cfg, err := parseSmartTunConfig(configJSON)
	if err != nil {
		res.Stage = "config"
		res.Detail = err.Error()
		return finish()
	}
	if timeoutMs <= 0 {
		timeoutMs = int(defaultSmartTunTestTimeout / time.Millisecond)
	}
	if timeoutMs < int(minSmartTunTestTimeout/time.Millisecond) {
		timeoutMs = int(minSmartTunTestTimeout / time.Millisecond)
	}
	if timeoutMs > int(maxSmartTunTestTimeout/time.Millisecond) {
		timeoutMs = int(maxSmartTunTestTimeout / time.Millisecond)
	}
	timeout := time.Duration(timeoutMs) * time.Millisecond
	var p config.CanonicalProfile
	if err := json.Unmarshal([]byte(profileJSON), &p); err != nil {
		res.Stage = StageProfileInvalid
		res.Detail = "profile JSON: " + err.Error()
		return finish()
	}
	if !p.IsV2() || p.WebRTC == nil {
		res.Stage = StageProfileInvalid
		res.Detail = config.LegacyProfileMessage
		return finish()
	}
	if err := config.ValidateProfile(&p); err != nil {
		res.Stage = StageProfileInvalid
		res.Detail = err.Error()
		return finish()
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	tr := webrtc.NewTransport()
	tr.Dial.IncludeLoopback = includeLoopback
	eff := cfg.Effective(smartTunPlatform)
	if eff.Strategy != smarttun.StrategyOff {
		tr.SmartTun = &eff
	}
	scfg := transportiface.SessionConfig{
		ClientID:    p.ClientCredentials.ClientID,
		AuthToken:   p.ClientCredentials.AuthToken,
		MTU:         clampMTU(int(p.MTU)),
		Slot:        randomSlot(),
		AuthTimeout: timeout,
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
		res.RTTMs = time.Since(started).Milliseconds()
		res.Stage = StageConnectFailed
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			res.Stage = "timeout"
		}
		res.Detail = err.Error()
		return finish()
	}
	defer func() { _ = sess.Close() }()
	handshake := time.Since(started)
	probeCtx, probeCancel := context.WithTimeout(ctx, timeout)
	probe, perr := sess.Probe(probeCtx)
	probeCancel()
	ms := handshake.Milliseconds()
	if ms < 1 {
		ms = 1
	}
	res.RTTMs = ms
	if perr != nil {
		res.Stage = StageProbeFailed
		res.Detail = perr.Error()
		return finish()
	}
	res.OK = true
	res.Stage = transportiface.StageDataPlaneOperational
	res.Detail = fmt.Sprintf("smart tun handshake ok: strategy=%s handshake_mtu=%d endpoint=%s probe_rtt=%.1fms",
		eff.Strategy, eff.HandshakeMTU, sess.Info().Endpoint, probe.RTTMs)
	return finish()
}
