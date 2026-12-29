package controller

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/dns"
	"github.com/upn-network/upn/core/go/internal/sysproxy"
	"github.com/upn-network/upn/core/go/internal/transportiface"
	"github.com/upn-network/upn/core/go/internal/webrtc"
)

// Stage values reported in StatusSnapshot.Stage. The transportiface.Stage*
// values are reported while the session is being established; the remaining
// ones are controller-local.
const (
	StageConnecting          = "connecting"
	StageEndpointUnreachable = "endpoint_unreachable"
	StageSessionFailed       = "session_failed"
	StageAuthFailed          = "auth_failed"
	StageDataPlaneFailed     = "data_plane_failed"
	StageProbeFailed         = transportiface.StageProbeFailed
)

// defaultProbeTimeout bounds the in-tunnel probe before a session is declared
// data-plane operational.
const defaultProbeTimeout = 5 * time.Second

// reconnectBackoff is the delay before each reconnect attempt; the last value
// repeats.
var reconnectBackoff = []time.Duration{0, 250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second}

// IsOperational reports whether state has an operational data plane:
// Connected (legacy UPN1 transports) or DataPlaneOperational (WebRTC, only set
// after a real in-tunnel probe).
func IsOperational(s ConnectionState) bool {
	return s == StateConnected || s == StateDataPlaneOperational
}

// isConnectingState reports whether a connect attempt is still in progress.
func isConnectingState(s ConnectionState) bool {
	switch s {
	case StateConnecting, StateEndpointReachable, StateSessionEstablishing, StateAuthenticated:
		return true
	}
	return false
}

// isBusyState reports whether a data plane is active or being set up, so
// Connect/SetTransport/SetMode must refuse to change things underneath it.
func isBusyState(s ConnectionState) bool {
	return isConnectingState(s) || s == StateConnected || s == StateDataPlaneOperational || s == StateDisconnecting
}

// SetProbeTimeout overrides how long the in-tunnel probe may take before the
// connect attempt fails with Stage "probe_failed". Default 5 s.
func (c *Controller) SetProbeTimeout(d time.Duration) {
	c.mu.Lock()
	c.probeTimeout = d
	c.mu.Unlock()
}

// SetWebRTCTransport overrides the WebRTC transport (tests, lab).
func (c *Controller) SetWebRTCTransport(t transportiface.Transport) {
	c.mu.Lock()
	c.webrtcTransport = t
	c.mu.Unlock()
}

func (c *Controller) getProbeTimeout() time.Duration {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.probeTimeout <= 0 {
		return defaultProbeTimeout
	}
	return c.probeTimeout
}

// applyStage advances the connection state machine from the transport's
// OnStage callback during the initial connect.
func (c *Controller) applyStage(gen uint64, stage string) {
	var next ConnectionState
	switch stage {
	case transportiface.StageEndpointReachable:
		next = StateEndpointReachable
	case transportiface.StageSessionEstablishing:
		next = StateSessionEstablishing
	case transportiface.StageAuthenticated:
		next = StateAuthenticated
	}
	c.mu.Lock()
	if c.connectGen != gen || !isConnectingState(c.state) {
		c.mu.Unlock()
		return
	}
	if stage != "" {
		c.stage = stage
	}
	if next != "" && c.state != next {
		c.state = next
	}
	c.mu.Unlock()
	c.emit(Event{Type: "state_changed", Payload: c.Status()})
}

// recordReconnectStage records progress while a reconnect is in flight without
// leaving the Reconnecting state.
func (c *Controller) recordReconnectStage(gen uint64, stage string) {
	c.mu.Lock()
	if c.connectGen != gen || c.state != StateReconnecting {
		c.mu.Unlock()
		return
	}
	if stage != "" {
		c.stage = stage
	}
	c.mu.Unlock()
}

// dialWebRTC connects to the profile's WebRTC endpoints and proves the data
// plane with a real in-tunnel probe. A session is only returned once the probe
// is answered; on probe failure the session is closed.
func (c *Controller) dialWebRTC(ctx context.Context, gen uint64, p config.CanonicalProfile, resumeToken string, slot uint8, reconnect bool) (transportiface.Session, transportiface.ProbeResult, string, error) {
	c.mu.RLock()
	tr := c.webrtcTransport
	c.mu.RUnlock()
	if tr == nil {
		tr = webrtc.NewTransport()
	}
	cfg := transportiface.SessionConfig{
		ClientID:    p.ClientCredentials.ClientID,
		AuthToken:   p.ClientCredentials.AuthToken,
		MTU:         int(p.MTU),
		ResumeToken: resumeToken,
		Slot:        int(slot),
	}
	for _, ep := range p.WebRTC.Endpoints {
		cfg.Endpoints = append(cfg.Endpoints, transportiface.Endpoint{
			Address:     ep.Address,
			Port:        ep.Port,
			Fingerprint: ep.DTLSFingerprint,
		})
	}
	if reconnect {
		cfg.OnStage = func(stage string) { c.recordReconnectStage(gen, stage) }
	} else {
		cfg.OnStage = func(stage string) { c.applyStage(gen, stage) }
	}

	sess, err := tr.Connect(ctx, cfg)
	if err != nil {
		return nil, transportiface.ProbeResult{}, StageSessionFailed, err
	}
	probeCtx, cancel := context.WithTimeout(ctx, c.getProbeTimeout())
	defer cancel()
	res, err := sess.Probe(probeCtx)
	if err != nil {
		_ = sess.Close()
		return nil, res, StageProbeFailed, fmt.Errorf("data plane probe failed: %w", err)
	}
	return sess, res, "", nil
}

// performConnectWebRTC runs the upn://v2 connect flow: WebRTC Direct session
// (EndpointReachable -> SessionEstablishing -> Authenticated), in-tunnel probe,
// then LocalProxy on s-N streams and DataPlaneOperational.
func (c *Controller) performConnectWebRTC(ctx context.Context, gen uint64, p config.CanonicalProfile, mode ConnectionMode) {
	if mode == ModeTUN {
		c.failConnect(gen, StageDataPlaneFailed, "TUN mode is not implemented in this build")
		return
	}
	sess, probe, failStage, err := c.dialWebRTC(ctx, gen, p, "", 0, false)
	if err != nil {
		if ctx.Err() != nil || !c.stillConnecting(gen) {
			return
		}
		c.failConnect(gen, failStage, err.Error())
		return
	}
	if ctx.Err() != nil || !c.stillConnecting(gen) {
		_ = sess.Close()
		return
	}

	// The probe answered: the tun data path works end to end. Install the
	// session as the LocalProxy upstream (s-N streams) and bring up the proxy.
	c.proxy.SetUpstream("", "", "", "", "")
	c.proxy.SetSession(sess)
	proxyAddr, err := c.proxy.Start("127.0.0.1:0")
	if err != nil {
		c.failConnect(gen, StageDataPlaneFailed, err.Error())
		return
	}
	if ctx.Err() != nil || !c.stillConnecting(gen) {
		return
	}
	if err := sysproxy.Enable(proxyAddr); err != nil {
		c.failConnect(gen, StageDataPlaneFailed, fmt.Sprintf("failed to set system proxy: %v", err))
		return
	}
	c.dns.ApplyForSession(dns.Config{
		Mode:        p.DNSDefaults.Mode,
		PrimaryV4:   p.DNSDefaults.PrimaryV4,
		SecondaryV4: p.DNSDefaults.SecondaryV4,
		PrimaryV6:   p.DNSDefaults.PrimaryV6,
		SecondaryV6: p.DNSDefaults.SecondaryV6,
	})

	now := time.Now().Unix()
	info := sess.Info()
	rttMs := int64(probe.RTTMs + 0.5)
	probeRTT := probe.RTTMs
	c.profiles.MarkConnected(p.ProfileID, now)

	c.mu.Lock()
	if c.connectGen != gen || !isConnectingState(c.state) {
		c.mu.Unlock()
		_ = sess.Close()
		return
	}
	c.state = StateDataPlaneOperational
	c.stage = transportiface.StageDataPlaneOperational
	c.activeTransport = transportiface.TransportWebRTC
	if p.ExitNodeAllowed {
		c.exitNode = info.Endpoint
	} else {
		c.exitNode = ""
	}
	c.endpoint = info.Endpoint
	c.session = sess
	c.resumeToken = info.ResumeToken
	c.resumeSlot = 0
	c.sessionStartedAt = now
	c.lastRTTMs = &rttMs
	c.lastProbeRTTMs = &probeRTT
	c.sessionVerified = true
	c.lastSampleTime = time.Now()
	c.connectDone = nil
	c.mu.Unlock()

	c.emit(Event{Type: "state_changed", Payload: c.Status()})
	go c.watchWebRTCSession(ctx, gen, sess, p)
}

// watchWebRTCSession waits for the session to die and then reconnects with
// backoff, resuming the same leased address through the session's resume token
// on a fresh credential slot. It runs until ctx is cancelled (Disconnect or a
// new Connect) or the controller leaves the WebRTC session states.
func (c *Controller) watchWebRTCSession(ctx context.Context, gen uint64, sess transportiface.Session, p config.CanonicalProfile) {
	select {
	case <-sess.Done():
	case <-ctx.Done():
		return
	}

	c.mu.Lock()
	if c.connectGen != gen || c.session != sess || c.state != StateDataPlaneOperational {
		c.mu.Unlock()
		return
	}
	c.state = StateReconnecting
	c.stage = transportiface.StageReconnecting
	c.sessionVerified = false
	c.session = nil
	c.mu.Unlock()
	c.proxy.SetSession(nil)
	_ = sess.Close()
	c.emit(Event{Type: "state_changed", Payload: c.Status()})

	for attempt := 0; ; attempt++ {
		if ctx.Err() != nil {
			return
		}
		delay := reconnectBackoff[min(attempt, len(reconnectBackoff)-1)]
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}

		c.mu.RLock()
		if c.connectGen != gen || c.state != StateReconnecting {
			c.mu.RUnlock()
			return
		}
		resume := c.resumeToken
		slot := c.resumeSlot
		c.mu.RUnlock()

		newSess, probe, _, err := c.dialWebRTC(ctx, gen, p, resume, slot, true)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("upn: webrtc reconnect attempt %d failed: %v", attempt+1, err)
			continue
		}

		// The new session passed the in-tunnel probe: swap it in. Connections
		// already accepted by the LocalProxy keep their old stream; new ones
		// use the new session.
		c.proxy.SetSession(newSess)
		c.mu.Lock()
		if c.connectGen != gen || c.state != StateReconnecting {
			c.mu.Unlock()
			c.proxy.SetSession(nil)
			_ = newSess.Close()
			return
		}
		info := newSess.Info()
		c.session = newSess
		if info.ResumeToken != "" {
			c.resumeToken = info.ResumeToken
		}
		c.resumeSlot = uint8((int(slot) + 1) % webrtc.CredentialSlots)
		c.reconnects++
		rttMs := int64(probe.RTTMs + 0.5)
		probeRTT := probe.RTTMs
		c.lastRTTMs = &rttMs
		c.lastProbeRTTMs = &probeRTT
		if info.Endpoint != "" {
			c.endpoint = info.Endpoint
			if p.ExitNodeAllowed {
				c.exitNode = info.Endpoint
			}
		}
		c.state = StateDataPlaneOperational
		c.stage = transportiface.StageDataPlaneOperational
		c.sessionVerified = true
		c.lastSampleTime = time.Now()
		c.mu.Unlock()
		c.emit(Event{Type: "state_changed", Payload: c.Status()})
		go c.watchWebRTCSession(ctx, gen, newSess, p)
		return
	}
}

// StatsSnapshot is the get_stats payload: controller session state plus the
// client-side per-hop counters of the active WebRTC session.
type StatsSnapshot struct {
	State            ConnectionState       `json:"state"`
	Stage            string                `json:"stage,omitempty"`
	Transport        string                `json:"transport"`
	ActiveTransport  string                `json:"active_transport"`
	ActiveProfileID  string                `json:"active_profile_id"`
	Endpoint         string                `json:"endpoint,omitempty"`
	Reconnects       uint64                `json:"reconnects"`
	HasResumeToken   bool                  `json:"has_resume_token"`
	LastProbeRTTMs   *float64              `json:"last_probe_rtt_ms,omitempty"`
	SessionStartedAt int64                 `json:"session_started_at"`
	ProxyRxBytes     uint64                `json:"proxy_rx_bytes"`
	ProxyTxBytes     uint64                `json:"proxy_tx_bytes"`
	Session          *transportiface.Stats `json:"session,omitempty"`
}

// Stats returns the controller state and the active session's counters.
func (c *Controller) Stats() StatsSnapshot {
	c.mu.RLock()
	snap := StatsSnapshot{
		State:            c.state,
		Stage:            c.stage,
		Transport:        c.transportOrDefault(),
		ActiveTransport:  c.activeTransport,
		Endpoint:         c.endpoint,
		Reconnects:       c.reconnects,
		HasResumeToken:   c.resumeToken != "",
		SessionStartedAt: c.sessionStartedAt,
		LastProbeRTTMs:   c.lastProbeRTTMs,
	}
	sess := c.session
	if p, ok := c.profiles.GetActive(); ok {
		snap.ActiveProfileID = p.ProfileID
	}
	c.mu.RUnlock()
	snap.ProxyRxBytes, snap.ProxyTxBytes = c.proxy.Stats()
	if sess != nil {
		st := sess.Stats()
		snap.Session = &st
	}
	return snap
}
