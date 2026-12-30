package controller

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/upn-network/upn/core/go/internal/clienthello"
	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/dns"
	"github.com/upn-network/upn/core/go/internal/netmemory"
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
	// StageAuthRejected is the reconnect failure stage for a permanent AUTH
	// rejection (unknown, revoked or expired client, changed credentials):
	// retrying cannot succeed, so the reconnect loop stops instead of
	// redialling forever (M9).
	StageAuthRejected    = "auth_rejected"
	StageProfileInvalid  = "profile_invalid"
	StageDataPlaneFailed = "data_plane_failed"
	StageProbeFailed     = transportiface.StageProbeFailed
)

// defaultProbeTimeout bounds the in-tunnel probe before a session is declared
// data-plane operational.
const defaultProbeTimeout = 5 * time.Second

// reconnectBackoff is the delay before each reconnect attempt; the last value
// repeats.
var reconnectBackoff = []time.Duration{0, 250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second}

// IsOperational reports whether state has an operational data plane:
// DataPlaneOperational, which is only set after a real in-tunnel probe.
func IsOperational(s ConnectionState) bool {
	return s == StateDataPlaneOperational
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
// Connect/SetMode must refuse to change things underneath it.
func isBusyState(s ConnectionState) bool {
	return isConnectingState(s) || s == StateDataPlaneOperational || s == StateDisconnecting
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

// SetEndpointMemory overrides the endpoint memory (tests, lab). A nil memory
// disables learning and keeps the profile order.
func (c *Controller) SetEndpointMemory(m *netmemory.Memory) {
	c.mu.Lock()
	c.memory = m
	c.mu.Unlock()
}

// EndpointMemory returns the learned endpoint statistics of the current
// network (the get_endpoint_memory payload). Candidates is never nil.
func (c *Controller) EndpointMemory() netmemory.Summary {
	c.mu.RLock()
	m := c.memory
	c.mu.RUnlock()
	if m == nil {
		return netmemory.Summary{Network: netmemory.CurrentNetwork(), Candidates: []netmemory.CandidateSummary{}}
	}
	s := m.Summary(netmemory.CurrentNetwork())
	if s.Candidates == nil {
		s.Candidates = []netmemory.CandidateSummary{}
	}
	return s
}

// SetEndpointLock sets or clears the manual endpoint lock. An empty value,
// "auto" or "none" clears it. The lock is validated, persisted in the endpoint
// memory file and used by every later connect: it is strict, only the matching
// endpoint is tried.
func (c *Controller) SetEndpointLock(lock string) error {
	norm, err := netmemory.NormalizeLock(lock)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.memory != nil {
		if err := c.memory.SetLock(norm); err != nil {
			return err
		}
	}
	c.endpointLock = norm
	return nil
}

// ClientHello returns the user's DTLS ClientHello mimicry profile ("auto",
// "chrome", "firefox" or "off"). Empty stored settings mean "auto".
func (c *Controller) ClientHello() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.clientHello == "" {
		return clienthello.Auto
	}
	return c.clientHello
}

// SetClientHello sets the DTLS ClientHello mimicry profile: "auto" (random
// Chrome or Firefox hello per session), "chrome", "firefox" or "off" (plain
// pion hello). The value is validated, persisted in the endpoint memory file
// and used by every later connect.
func (c *Controller) SetClientHello(profile string) error {
	norm, err := clienthello.Normalize(profile)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.memory != nil {
		if err := c.memory.SetClientHello(norm); err != nil {
			return err
		}
	}
	c.clientHello = norm
	return nil
}

// transportForDial returns the transport a connect attempt should use: a copy
// of the WebRTC transport with the endpoint memory and the endpoint lock
// attached, so the per-network learning applies to every dial.
func (c *Controller) transportForDial() transportiface.Transport {
	c.mu.RLock()
	tr := c.webrtcTransport
	mem := c.memory
	lock := c.endpointLock
	hello := c.clientHello
	c.mu.RUnlock()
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
		return &cp
	}
	return tr
}

// lockedEndpointIn reports whether a strict endpoint lock is active and
// matches one of the profile's endpoints (a lock that matches nothing is
// ignored by the transport and automatic ordering is used).
func (c *Controller) lockedEndpointIn(p config.CanonicalProfile) bool {
	c.mu.RLock()
	lock := strings.TrimSpace(c.endpointLock)
	mem := c.memory
	c.mu.RUnlock()
	if lock == "" && mem != nil {
		lock = mem.Lock()
	}
	if lock == "" {
		return false
	}
	for _, ep := range p.WebRTC.Endpoints {
		if netmemory.MatchLock(lock, net.JoinHostPort(ep.Address, strconv.Itoa(ep.Port))) {
			return true
		}
	}
	return false
}

// recordProbeFailure records a failed in-tunnel probe against the endpoint
// that authenticated but carried no data, so the next connect deprioritises
// it on this network.
func (c *Controller) recordProbeFailure(endpoint string) {
	if endpoint == "" {
		return
	}
	c.mu.RLock()
	mem := c.memory
	c.mu.RUnlock()
	if mem == nil {
		return
	}
	mem.RecordFailure(netmemory.CurrentNetwork(), endpoint)
}

// setInitialSlotForTest pins the credential slot a fresh connect starts on.
// Production picks a random slot per connect (pickInitialSlot).
func (c *Controller) setInitialSlotForTest(fn func() int) {
	c.mu.Lock()
	c.slotPicker = fn
	c.mu.Unlock()
}

// pickInitialSlot returns the credential slot a fresh connect starts on. It is
// random so two client processes that never saw each other's session (a crash
// followed by a restart) rarely pick the same ufrag inside one credential
// window; the connect loop then walks the remaining slots.
func (c *Controller) pickInitialSlot() int {
	c.mu.RLock()
	fn := c.slotPicker
	c.mu.RUnlock()
	if fn != nil {
		s := fn()
		if s < 0 {
			s = 0
		}
		return s % webrtc.CredentialSlots
	}
	var b [1]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0
	}
	return int(b[0]) % webrtc.CredentialSlots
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
// is answered; on probe failure the session is closed, the endpoint is
// recorded as failing on this network and returned so the caller can try the
// next endpoint of the profile (autopilot fallback).
//
// endpoints listed in exclude (keys "addr:port") are skipped; when none is
// left the call fails with StageProbeFailed and an error naming the number of
// endpoints that failed the probe.
func (c *Controller) dialWebRTC(ctx context.Context, gen uint64, p config.CanonicalProfile, resumeToken string, slot uint8, reconnect bool, exclude map[string]bool) (transportiface.Session, transportiface.ProbeResult, string, string, error) {
	tr := c.transportForDial()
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
		if exclude[net.JoinHostPort(ep.Address, strconv.Itoa(ep.Port))] {
			continue
		}
		cfg.Endpoints = append(cfg.Endpoints, transportiface.Endpoint{
			Address:     ep.Address,
			Port:        ep.Port,
			Fingerprint: ep.DTLSFingerprint,
		})
	}
	if len(cfg.Endpoints) == 0 {
		return nil, transportiface.ProbeResult{}, "", StageProbeFailed,
			fmt.Errorf("all %d endpoint(s) of the profile failed the data-plane probe", len(p.WebRTC.Endpoints))
	}
	if reconnect {
		cfg.OnStage = func(stage string) { c.recordReconnectStage(gen, stage) }
	} else {
		cfg.OnStage = func(stage string) { c.applyStage(gen, stage) }
	}

	sess, err := tr.Connect(ctx, cfg)
	if err != nil {
		return nil, transportiface.ProbeResult{}, "", StageSessionFailed, err
	}
	probeCtx, cancel := context.WithTimeout(ctx, c.getProbeTimeout())
	defer cancel()
	res, err := sess.Probe(probeCtx)
	if err != nil {
		dialed := sess.Info().Endpoint
		_ = sess.Close()
		c.recordProbeFailure(dialed)
		return nil, res, dialed, StageProbeFailed, fmt.Errorf("data plane probe failed: %w", err)
	}
	return sess, res, "", "", nil
}

// performConnectWebRTC runs the upn://v2 connect flow: WebRTC Direct session
// (EndpointReachable -> SessionEstablishing -> Authenticated), in-tunnel probe,
// then either LocalProxy on s-N streams (System Proxy mode) or the OS TUN
// adapter fed by the tun channel (TUN mode), and DataPlaneOperational.
func (c *Controller) performConnectWebRTC(ctx context.Context, gen uint64, p config.CanonicalProfile, mode ConnectionMode) {
	// A fresh connect starts on a random credential slot and walks the other
	// slots if the server never answers. The server demuxes STUN by ufrag and
	// keeps a session whose client vanished (crash, killed process, cable
	// pulled) until ICE declares it failed; a new client within the same
	// 60 s credential window that reuses that ufrag would talk to the dead
	// session's ICE/DTLS state and time out. A different slot is a different
	// ufrag, so the server creates a fresh session right away.
	// A fresh connect always probes the current default route (the cache is
	// only for the stats polling path).
	netmemory.InvalidateNetworkCache()
	startSlot := c.pickInitialSlot()
	var sess transportiface.Session
	var probe transportiface.ProbeResult
	var failStage string
	var err error
	usedSlot := startSlot
	// excluded holds the endpoints whose in-tunnel probe failed during this
	// connect: the autopilot tries the next endpoint of the profile instead of
	// hammering the one that authenticated but carried no data. Each probe
	// failure is recorded in the endpoint memory, so the next connect starts
	// with the working endpoint first.
	excluded := map[string]bool{}
	maxAttempts := webrtc.CredentialSlots + len(p.WebRTC.Endpoints)
	for attempt := 0; attempt < maxAttempts; attempt++ {
		slot := uint8((startSlot + attempt) % webrtc.CredentialSlots)
		var dialed string
		sess, probe, dialed, failStage, err = c.dialWebRTC(ctx, gen, p, "", slot, false, excluded)
		if err == nil {
			usedSlot = int(slot)
			break
		}
		if ctx.Err() != nil || !c.stillConnecting(gen) {
			return
		}
		if failStage == StageProbeFailed {
			// A strict endpoint lock never falls back to another endpoint:
			// excluding the locked endpoint would leave the lock matching
			// nothing and the next attempt would silently use automatic
			// ordering. Report the probe failure instead.
			if c.lockedEndpointIn(p) {
				break
			}
			// The session came up but the data plane did not answer: skip this
			// endpoint and try the next one. When every endpoint has failed
			// the probe, report it (dialWebRTC names the count).
			if dialed != "" {
				excluded[dialed] = true
			}
			if len(excluded) >= len(p.WebRTC.Endpoints) {
				break
			}
			continue
		}
		// Only a failure before the session was authenticated can be a slot
		// collision; a probe failure means the session came up, so retrying
		// on another slot would just hide the real problem.
		if failStage != StageSessionFailed && failStage != StageEndpointUnreachable {
			break
		}
	}
	if err != nil {
		c.failConnect(gen, failStage, err.Error())
		return
	}
	if ctx.Err() != nil || !c.stillConnecting(gen) {
		_ = sess.Close()
		return
	}

	info := sess.Info()
	// Transport.Connect races several endpoints on different credential slots
	// when the first one is slow (M7), so the slot that actually came up is
	// the one reported by the session, not the one the loop asked for.
	usedSlot = info.Slot
	var pump *tunPump
	activeTransport := transportiface.TransportWebRTC
	fallbackReason := ""
	if mode == ModeTUN {
		// TUN mode is the desktop default for upn://v2 profiles: bring up the
		// OS adapter and feed it from the session's tun channel. No LocalProxy,
		// no system proxy: every IP packet of the machine goes adapter -> tun
		// channel -> server TUN (and back).
		activeTransport = transportWebRCTTUN
		pump, err = c.activateTUN(p, info)
		if err != nil {
			// The adapter needs the Wintun driver and an elevated process on
			// Windows (root + /dev/net/tun on Linux). When it cannot be
			// activated the session itself is healthy (the in-tunnel probe
			// already answered), so fall back to System Proxy on the same
			// session instead of failing the connection. The status carries
			// the reason so the UI can say why TUN is not in use.
			log.Printf("upn: TUN adapter could not be activated (%v); falling back to System Proxy mode", err)
			fallbackReason = fmt.Sprintf("tun_unavailable: %v", err)
			mode = ModeSystemProxy
			activeTransport = transportiface.TransportWebRTC
			pump = nil
		} else if ctx.Err() != nil || !c.stillConnecting(gen) {
			pump.Close()
			_ = sess.Close()
			return
		} else {
			pump.SetSession(sess)
			pump.Start()
		}
	}
	if mode != ModeTUN {
		// The probe answered: the tun data path works end to end. Install the
		// session as the LocalProxy stream source (s-N streams) and bring up
		// the proxy.
		c.proxy.SetSession(sess)
		proxyAddr, err := c.proxy.Start("127.0.0.1:0")
		if err != nil {
			_ = sess.Close()
			c.failConnect(gen, StageDataPlaneFailed, err.Error())
			return
		}
		if ctx.Err() != nil || !c.stillConnecting(gen) {
			_ = sess.Close()
			return
		}
		if err := sysproxy.Enable(proxyAddr); err != nil {
			// Platforms where UPN does not manage the system proxy (Linux,
			// Android, macOS) report ErrUnsupported: the session and the local
			// proxy are fine, so keep the connection and say in the status that
			// only applications pointed at the local proxy are tunnelled
			// (M12). Any other error is a real failure.
			if errors.Is(err, sysproxy.ErrUnsupported) {
				log.Printf("upn: system proxy is not available here (%v); the local proxy at %s stays up", err, proxyAddr)
				reason := "system_proxy_unsupported: local proxy only at " + proxyAddr
				if fallbackReason == "" {
					fallbackReason = reason
				} else {
					fallbackReason += "; " + reason
				}
			} else {
				_ = sess.Close()
				c.failConnect(gen, StageDataPlaneFailed, fmt.Sprintf("failed to set system proxy: %v", err))
				return
			}
		}
		// System Proxy mode resolves through the LocalProxy's DNS path; TUN
		// mode configures DNS on the TUN adapter itself (tunnel.Config.DNS)
		// and must not touch the system resolver settings.
		c.dns.ApplyForSession(dns.Config{
			Mode:        p.DNSDefaults.Mode,
			PrimaryV4:   p.DNSDefaults.PrimaryV4,
			SecondaryV4: p.DNSDefaults.SecondaryV4,
			PrimaryV6:   p.DNSDefaults.PrimaryV6,
			SecondaryV6: p.DNSDefaults.SecondaryV6,
		})
	}

	now := time.Now().Unix()
	rttMs := int64(probe.RTTMs + 0.5)
	probeRTT := probe.RTTMs
	c.profiles.MarkConnected(p.ProfileID, now)

	c.mu.Lock()
	if c.connectGen != gen || !isConnectingState(c.state) {
		c.mu.Unlock()
		_ = sess.Close()
		if pump != nil {
			pump.Close()
			c.tun.Deactivate()
		}
		return
	}
	c.state = StateDataPlaneOperational
	c.stage = transportiface.StageDataPlaneOperational
	c.activeTransport = activeTransport
	if p.ExitNodeAllowed {
		c.exitNode = info.Endpoint
	} else {
		c.exitNode = ""
	}
	c.endpoint = info.Endpoint
	c.vpnIP = info.VPNIP
	c.session = sess
	c.tunPump = pump
	c.fallbackReason = fallbackReason
	c.resumeToken = info.ResumeToken
	c.resumeSlot = uint8((usedSlot + 1) % webrtc.CredentialSlots)
	c.sessionStartedAt = now
	c.lastRTTMs = &rttMs
	c.lastProbeRTTMs = &probeRTT
	c.sessionVerified = true
	c.lastSampleTime = time.Now()
	c.connectDone = nil
	c.mu.Unlock()

	c.emit(Event{Type: "state_changed", Payload: c.Status()})
	if fallbackReason != "" {
		c.emit(Event{Type: "tun_fallback", Payload: fallbackReason})
	}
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
	pump := c.tunPump
	c.mu.Unlock()
	c.proxy.SetSession(nil)
	if pump != nil {
		// TUN mode: the adapter, its routes and DNS stay up; packets read
		// from it are dropped until a new session is attached.
		pump.SetSession(nil)
	}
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
		baseSlot := int(c.resumeSlot)
		c.mu.RUnlock()
		// Walk the credential slots on every attempt (M9): the server demuxes
		// STUN by ufrag and keeps a session whose client vanished until ICE
		// declares it failed, so redialling with the same slot would talk to
		// the dead session's ICE/DTLS state and time out again.
		slot := uint8((baseSlot + attempt) % webrtc.CredentialSlots)
		// A network change (new Wi-Fi, Ethernet, hotspot) leaves the server
		// endpoint bypass routes pointing at the old gateway; move them to
		// the current default route before dialling (M16).
		if pump != nil {
			c.refreshTUNBypass(pump, p)
		}

		newSess, probe, _, _, err := c.dialWebRTC(ctx, gen, p, resume, slot, true, nil)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			// A permanent AUTH rejection (revoked/expired client, changed
			// credentials) will not succeed on any slot: stop retrying and
			// report it instead of looping forever (M9).
			var ae *webrtc.AuthRejectedError
			if errors.As(err, &ae) && ae.Permanent() {
				log.Printf("upn: webrtc reconnect rejected permanently: %v", err)
				c.failReconnect(gen, StageAuthRejected, err.Error())
				return
			}
			log.Printf("upn: webrtc reconnect attempt %d failed: %v", attempt+1, err)
			continue
		}

		// TUN mode: a resumed session can come back on a different lease. Move
		// the adapter address before the new session starts delivering
		// packets; if that fails, close the session and retry.
		if pump != nil {
			if rerr := c.reconfigureTUNLease(pump, p, newSess.Info()); rerr != nil {
				log.Printf("upn: webrtc reconnect: TUN lease reconfigure failed: %v", rerr)
				_ = newSess.Close()
				continue
			}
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
		if info.VPNIP != "" {
			c.vpnIP = info.VPNIP
		}
		if info.ResumeToken != "" {
			c.resumeToken = info.ResumeToken
		}
		c.resumeSlot = uint8((info.Slot + 1) % webrtc.CredentialSlots)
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
		if pump != nil {
			pump.SetSession(newSess)
		}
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
	VPNIP            string                `json:"vpn_ip,omitempty"`
	Reconnects       uint64                `json:"reconnects"`
	HasResumeToken   bool                  `json:"has_resume_token"`
	LastProbeRTTMs   *float64              `json:"last_probe_rtt_ms,omitempty"`
	SessionStartedAt int64                 `json:"session_started_at"`
	ProxyRxBytes     uint64                `json:"proxy_rx_bytes"`
	ProxyTxBytes     uint64                `json:"proxy_tx_bytes"`
	Session          *transportiface.Stats `json:"session,omitempty"`
	// EndpointMemory is the learned per-network endpoint state (last winner,
	// lock, per-endpoint success rate, EMA latency and cooldown).
	EndpointMemory *netmemory.Summary `json:"endpoint_memory,omitempty"`
}

// Stats returns the controller state and the active session's counters.
func (c *Controller) Stats() StatsSnapshot {
	c.mu.RLock()
	snap := StatsSnapshot{
		State:            c.state,
		Stage:            c.stage,
		Transport:        TransportWebRTC,
		ActiveTransport:  c.activeTransport,
		Endpoint:         c.endpoint,
		VPNIP:            c.vpnIP,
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
	if mem := c.EndpointMemory(); len(mem.Candidates) > 0 || mem.Lock != "" || mem.LastWinner != "" {
		snap.EndpointMemory = &mem
	}
	return snap
}
