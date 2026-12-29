package controller

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"runtime"
	"sync"
	"time"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/dns"
	"github.com/upn-network/upn/core/go/internal/dpi"
	"github.com/upn-network/upn/core/go/internal/profile"
	"github.com/upn-network/upn/core/go/internal/splittunnel"
	"github.com/upn-network/upn/core/go/internal/sysproxy"
	"github.com/upn-network/upn/core/go/internal/transportiface"
	"github.com/upn-network/upn/core/go/internal/webrtc"
	"github.com/upn-network/upn/core/go/transport"
	"github.com/upn-network/upn/core/go/tunnel"
)

type ConnectionState string

const (
	StateDisconnected  ConnectionState = "Disconnected"
	StateConnecting    ConnectionState = "Connecting"
	StateConnected     ConnectionState = "Connected"
	StateReconnecting  ConnectionState = "Reconnecting"
	StateDisconnecting ConnectionState = "Disconnecting"
	StateError         ConnectionState = "Error"

	// WebRTC session states (plan §8). They are passed through in order:
	// EndpointReachable (profile valid, UDP socket bound) ->
	// SessionEstablishing (STUN/DTLS) -> Authenticated (AUTH_OK) ->
	// DataPlaneOperational (in-tunnel probe answered). Any failure ends in
	// Error with Stage naming the failed step.
	StateEndpointReachable    ConnectionState = "EndpointReachable"
	StateSessionEstablishing  ConnectionState = "SessionEstablishing"
	StateAuthenticated        ConnectionState = "Authenticated"
	StateDataPlaneOperational ConnectionState = "DataPlaneOperational"
)

type ConnectionMode string

const (
	ModeSystemProxy ConnectionMode = "system_proxy"
	ModeTUN         ConnectionMode = "tun"
)

// transportUPN1TCP is the transport actually used by the working data plane:
// the local proxy speaks UPN1 over a plain TCP connection to the server.
const transportUPN1TCP = "upn1_tcp"
const transportUPN1WSS = "upn1_wss"

// transportWebRCTTUN is ActiveTransport while TUN mode runs on the WebRTC
// tun channel (plan §8: System Proxy mode reports "webrtc", TUN mode reports
// "webrtc_tun").
const transportWebRCTTUN = "webrtc_tun"

// Transport preferences select whether the local proxy reaches the server
// over plain TCP (UPN1) or over TLS WebSocket (UPN1 inside a wss:// stream).
const (
	TransportTCP = "tcp"
	TransportWSS = "wss"
	// TransportWebRTC selects the upn://v2 WebRTC Direct data plane.
	TransportWebRTC = "webrtc"
)

type StatusSnapshot struct {
	State            ConnectionState `json:"state"`
	Stage            string          `json:"stage,omitempty"`
	ActiveProfileID  string          `json:"active_profile_id"`
	Mode             ConnectionMode  `json:"mode"`
	Transport        string          `json:"transport"`
	DPIVector        string          `json:"dpi_vector"`
	SplitMode        string          `json:"split_mode"`
	SplitSelected    []string        `json:"split_selected,omitempty"`
	ActiveTransport  string          `json:"active_transport"`
	ExitNode         string          `json:"exit_node"`
	SessionStartedAt int64           `json:"session_started_at"`
	LocalProxyAddr   string          `json:"local_proxy_addr"`
	LastError        string          `json:"last_error"`
	SessionVerified  bool            `json:"session_verified"`
	// Endpoint is the server endpoint of the active WebRTC session
	// ("addr:port"), for display in the UI.
	Endpoint string `json:"endpoint,omitempty"`
}

type MetricsSnapshot struct {
	RTTMs               *int64  `json:"rtt_ms"`
	DownloadBPS         uint64  `json:"download_bps"`
	UploadBPS           uint64  `json:"upload_bps"`
	SessionDurationSecs int64   `json:"session_duration_secs"`
	PacketLossPct       float64 `json:"packet_loss_pct"`
	ActiveTransport     string  `json:"active_transport"`
	RxBytes             uint64  `json:"rx_bytes"`
	TxBytes             uint64  `json:"tx_bytes"`
}

type DiagnosticCheck struct {
	Name    string `json:"name"`
	Passed  bool   `json:"passed"`
	Detail  string `json:"detail"`
	Latency int64  `json:"latency_ms"`
}

type Event struct {
	Type    string `json:"type"`
	Payload any    `json:"payload"`
}

type Controller struct {
	mu               sync.RWMutex
	state            ConnectionState
	mode             ConnectionMode
	transport        string
	dpiVector        string
	splitMode        string
	splitSelected    []string
	activeTransport  string
	exitNode         string
	sessionStartedAt int64
	lastError        string
	lastRTTMs        *int64
	lastProbeRTTMs   *float64
	sessionVerified  bool
	lastRxBytes      uint64
	lastTxBytes      uint64
	lastSampleTime   time.Time

	// WebRTC session state (plan §8).
	stage        string
	session      transportiface.Session
	resumeToken  string
	resumeSlot   uint8
	reconnects   uint64
	endpoint     string
	vpnIP        string
	probeTimeout time.Duration
	// slotPicker chooses the credential slot of a fresh connect (nil: random
	// per connect, see pickInitialSlot). Tests pin it to make the slot
	// deterministic.
	slotPicker func() int

	webrtcTransport transportiface.Transport

	// tunPump is set while TUN mode is active: it moves packets between the
	// OS TUN adapter (owned by c.tun) and c.session's tun channel.
	tunPump *tunPump

	// connectGen invalidates an in-flight connection attempt whenever the
	// attempt is cancelled or superseded. Every side effect of performConnect
	// is guarded by stillConnecting(gen).
	connectGen    uint64
	connectCancel context.CancelFunc
	connectDone   chan struct{}

	profiles *profile.Store
	dns      *dns.Manager
	proxy    *transport.LocalProxy
	tun      *tunnel.Manager

	subsMu sync.Mutex
	subs   map[chan Event]struct{}
}

func NewController() *Controller {
	if err := sysproxy.RecoverIfNeeded(); err != nil {
		log.Printf("sysproxy recovery: %v", err)
	}
	return &Controller{
		state:     StateDisconnected,
		mode:      ModeSystemProxy,
		transport: TransportWSS,
		dpiVector: "auto",
		splitMode: splittunnel.ModeAll,
		profiles:  profile.NewStore(),
		dns:       dns.NewManager(),
		proxy:     transport.NewLocalProxy(),
		tun:       tunnel.NewManager(),
		subs:      make(map[chan Event]struct{}),

		probeTimeout:    defaultProbeTimeout,
		webrtcTransport: webrtc.NewTransport(),
	}
}

func (c *Controller) Subscribe() chan Event {
	ch := make(chan Event, 32)
	c.subsMu.Lock()
	c.subs[ch] = struct{}{}
	c.subsMu.Unlock()
	return ch
}

func (c *Controller) Unsubscribe(ch chan Event) {
	c.subsMu.Lock()
	delete(c.subs, ch)
	close(ch)
	c.subsMu.Unlock()
}

func (c *Controller) emit(ev Event) {
	c.subsMu.Lock()
	defer c.subsMu.Unlock()
	for ch := range c.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (c *Controller) Status() StatusSnapshot {
	c.mu.RLock()
	defer c.mu.RUnlock()
	activeID := ""
	if p, ok := c.profiles.GetActive(); ok {
		activeID = p.ProfileID
	}
	return StatusSnapshot{
		State:            c.state,
		Stage:            c.stage,
		ActiveProfileID:  activeID,
		Mode:             c.mode,
		Transport:        c.transportOrDefault(),
		DPIVector:        c.dpiVectorOrDefault(),
		SplitMode:        c.splitModeOrDefault(),
		SplitSelected:    append([]string(nil), c.splitSelected...),
		ActiveTransport:  c.activeTransport,
		ExitNode:         c.exitNode,
		SessionStartedAt: c.sessionStartedAt,
		LocalProxyAddr:   c.proxy.Addr(),
		LastError:        c.lastError,
		SessionVerified:  c.sessionVerified,
		Endpoint:         c.endpoint,
	}
}

func (c *Controller) Connect(profileID string) error {
	c.mu.Lock()
	if isBusyState(c.state) {
		c.mu.Unlock()
		return fmt.Errorf("cannot connect while state is %s", c.state)
	}
	if profileID != "" {
		if err := c.profiles.Select(profileID); err != nil {
			c.mu.Unlock()
			return err
		}
	}
	activeProfile, ok := c.profiles.GetActive()
	if !ok {
		c.mu.Unlock()
		return errors.New("no active profile selected")
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.connectGen++
	gen := c.connectGen
	done := make(chan struct{})
	c.connectDone = done
	c.connectCancel = cancel
	c.state = StateConnecting
	c.stage = StageConnecting
	c.lastError = ""
	c.sessionVerified = false
	c.activeTransport = ""
	c.exitNode = ""
	c.endpoint = ""
	c.vpnIP = ""
	stale := c.session
	c.session = nil
	c.resumeToken = ""
	c.resumeSlot = 0
	c.reconnects = 0
	stalePump := c.tunPump
	c.tunPump = nil
	mode := c.mode
	preferredTransport := c.transportOrDefault()
	preferredVector := c.dpiVectorOrDefault()
	splitMode, splitSelected := c.splitModeOrDefault(), append([]string(nil), c.splitSelected...)
	c.mu.Unlock()
	if stalePump != nil {
		stalePump.Close()
	}
	if stale != nil {
		c.proxy.SetSession(nil)
		_ = stale.Close()
	}
	c.proxy.SetDPIVector(preferredVector)
	c.proxy.SetSplit(splitMode, splitSelected)

	c.emit(Event{Type: "state_changed", Payload: c.Status()})

	go c.performConnect(ctx, gen, done, activeProfile, mode, preferredTransport)
	return nil
}

func (c *Controller) splitModeOrDefault() string {
	if c.splitMode == "" {
		return splittunnel.ModeAll
	}
	return c.splitMode
}

// SplitConfig returns the current split-tunneling mode and selected apps.
func (c *Controller) SplitConfig() (string, []string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.splitModeOrDefault(), append([]string(nil), c.splitSelected...)
}

// SetSplit configures split tunneling: "all", "selected" or "smart".
func (c *Controller) SetSplit(mode string, selected []string) error {
	m := splittunnel.NormalizeMode(mode)
	sel := splittunnel.NormalizeSelected(selected)
	c.mu.Lock()
	c.splitMode = m
	c.splitSelected = sel
	c.mu.Unlock()
	c.proxy.SetSplit(m, sel)
	c.emit(Event{Type: "state_changed", Payload: c.Status()})
	return nil
}

func (c *Controller) dpiVectorOrDefault() string {
	if c.dpiVector == "" {
		return "auto"
	}
	return c.dpiVector
}

// DPIVector returns the configured DPI-evasion vector name.
func (c *Controller) DPIVector() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.dpiVectorOrDefault()
}

// SetDPIVector selects the DPI-evasion vector applied to new tunneled
// connections.
func (c *Controller) SetDPIVector(name string) error {
	normalized := dpi.Normalize(name)
	c.mu.Lock()
	c.dpiVector = normalized
	c.mu.Unlock()
	c.proxy.SetDPIVector(normalized)
	c.emit(Event{Type: "state_changed", Payload: c.Status()})
	return nil
}

func (c *Controller) transportOrDefault() string {
	if c.transport == TransportWSS || c.transport == "ws" {
		return TransportWSS
	}
	if c.transport == TransportTCP {
		return TransportTCP
	}
	if c.transport == TransportWebRTC {
		return TransportWebRTC
	}
	return TransportWSS
}

// Transport returns the configured upstream transport ("tcp", "wss" or
// "webrtc").
func (c *Controller) Transport() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.transportOrDefault()
}

// SetTransport selects the transport used for the next connection. Switching
// while connected requires a disconnect first so the active data plane is
// torn down cleanly.
func (c *Controller) SetTransport(mode string) error {
	if mode == "ws" {
		mode = TransportWSS
	}
	if mode != TransportTCP && mode != TransportWSS && mode != TransportWebRTC {
		return fmt.Errorf("invalid transport %q", mode)
	}
	c.mu.Lock()
	if isBusyState(c.state) {
		c.mu.Unlock()
		return fmt.Errorf("cannot change transport while %s; disconnect first", c.state)
	}
	changed := c.transport != mode
	c.transport = mode
	c.mu.Unlock()
	if changed {
		c.emit(Event{Type: "state_changed", Payload: c.Status()})
	}
	return nil
}

// stillConnecting reports whether gen is still the live connection attempt.
func (c *Controller) stillConnecting(gen uint64) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.connectGen == gen && isConnectingState(c.state)
}

// orderEndpointsForTransport prefers the HTTPS port (443) for WSS so
// TLS WebSocket works in networks where the QUIC port is blocked.
func orderEndpointsForTransport(endpoints []string, transport string) []string {
	ordered := append([]string(nil), endpoints...)
	if transport != TransportWSS && transport != "ws" {
		return ordered
	}
	preferred := make([]string, 0, len(ordered))
	rest := make([]string, 0, len(ordered))
	for _, ep := range ordered {
		if _, port, err := net.SplitHostPort(ep); err == nil && port == "443" {
			preferred = append(preferred, ep)
		} else {
			rest = append(rest, ep)
		}
	}
	return append(preferred, rest...)
}

func (c *Controller) performConnect(ctx context.Context, gen uint64, done chan struct{}, p config.CanonicalProfile, mode ConnectionMode, preferredTransport string) {
	defer close(done)

	if ctx.Err() != nil || !c.stillConnecting(gen) {
		return
	}

	// WebRTC Direct (upn://v2) profiles carry their own endpoints, server
	// identity and signature: they never use the legacy UPN1 probes.
	if p.WebRTC != nil {
		c.performConnectWebRTC(ctx, gen, p, mode)
		return
	}
	if preferredTransport == TransportWebRTC {
		c.failConnect(gen, StageEndpointUnreachable, "profile is not a upn://v2 WebRTC profile; re-import it from an updated server")
		return
	}

	// 1. Endpoint reachability (separate from session authentication).
	var chosenEndpoint string
	var rtt time.Duration
	var probeErr error
	for _, ep := range orderEndpointsForTransport(p.ServerEndpoints, preferredTransport) {
		if ctx.Err() != nil || !c.stillConnecting(gen) {
			return
		}
		d, err := transport.ProbeEndpoint(ctx, ep)
		if err == nil {
			chosenEndpoint = ep
			rtt = d
			probeErr = nil
			break
		}
		probeErr = err
	}
	if chosenEndpoint == "" {
		msg := "server unreachable"
		if probeErr != nil {
			msg = fmt.Sprintf("server unreachable: %v", probeErr)
		}
		c.failConnect(gen, StageEndpointUnreachable, msg)
		return
	}
	if ctx.Err() != nil || !c.stillConnecting(gen) {
		return
	}

	// 2. Activate the data plane for the chosen mode.
	verified := false
	if mode == ModeTUN {
		// TUN mode is implemented only on top of the WebRTC tun channel
		// (upn://v2 profiles). The legacy UPN1 transports have no packet
		// channel to feed a TUN adapter, so refuse clearly instead of
		// reporting a data plane that cannot carry traffic.
		c.failConnect(gen, StageDataPlaneFailed, "TUN mode requires a upn://v2 WebRTC profile; re-import the profile from an updated server")
		return
	} else {
		c.proxy.SetTransportMode(preferredTransport)
		c.proxy.SetUpstream(chosenEndpoint, p.PeerIdentity, p.ClientCredentials.ClientID, p.ClientCredentials.AuthToken, p.ServerPin)
		proxyAddr, err := c.proxy.Start("127.0.0.1:0")
		if err != nil {
			c.failConnect(gen, StageDataPlaneFailed, err.Error())
			return
		}
		if ctx.Err() != nil || !c.stillConnecting(gen) {
			return
		}

		// 3. Authenticate the tunnel session. This is independent from the
		// endpoint probe: an open port is not an authenticated peer.
		sessionRTT, verifyErr := transport.VerifySession(ctx, chosenEndpoint, p.PeerIdentity, p.ClientCredentials.ClientID, p.ClientCredentials.AuthToken, preferredTransport, p.ServerPin)
		switch {
		case verifyErr == nil:
			verified = true
			rtt = sessionRTT
		case ctx.Err() != nil || !c.stillConnecting(gen):
			return
		case errors.Is(verifyErr, transport.ErrHandshakeRejected):
			c.failConnect(gen, StageAuthFailed, "server rejected client credentials")
			return
		case errors.Is(verifyErr, transport.ErrServerPinMissing):
			c.failConnect(gen, StageAuthFailed, "profile has no server key pin; re-import the profile from an updated server")
			return
		case errors.Is(verifyErr, transport.ErrServerPinMismatch):
			c.failConnect(gen, StageAuthFailed, "server key pin mismatch: the server's TLS key does not match the profile")
			return
		default:
			c.failConnect(gen, StageSessionFailed, verifyErr.Error())
			return
		}
		if ctx.Err() != nil || !c.stillConnecting(gen) {
			return
		}
		if err := sysproxy.Enable(proxyAddr); err != nil {
			c.failConnect(gen, StageDataPlaneFailed, fmt.Sprintf("failed to set system proxy: %v", err))
			return
		}
	}

	if ctx.Err() != nil || !c.stillConnecting(gen) {
		return
	}

	// 4. Apply DNS safely.
	c.dns.ApplyForSession(dns.Config{
		Mode:        p.DNSDefaults.Mode,
		PrimaryV4:   p.DNSDefaults.PrimaryV4,
		SecondaryV4: p.DNSDefaults.SecondaryV4,
		PrimaryV6:   p.DNSDefaults.PrimaryV6,
		SecondaryV6: p.DNSDefaults.SecondaryV6,
	})

	// 5. Transition to Connected only after the data plane is operational.
	now := time.Now().Unix()
	rttMs := rtt.Milliseconds()
	c.profiles.MarkConnected(p.ProfileID, now)

	c.mu.Lock()
	if c.connectGen != gen || c.state != StateConnecting {
		c.mu.Unlock()
		return
	}
	c.state = StateConnected
	c.stage = transportiface.StageDataPlaneOperational
	if mode == ModeTUN {
		c.activeTransport = "tun"
	} else if preferredTransport == TransportWSS || preferredTransport == "ws" {
		c.activeTransport = transportUPN1WSS
	} else {
		c.activeTransport = transportUPN1TCP
	}
	if p.ExitNodeAllowed {
		c.exitNode = chosenEndpoint
	} else {
		c.exitNode = ""
	}
	c.sessionStartedAt = now
	c.lastRTTMs = &rttMs
	c.sessionVerified = verified
	c.lastSampleTime = time.Now()
	c.connectCancel = nil
	c.connectDone = nil
	c.mu.Unlock()

	c.emit(Event{Type: "state_changed", Payload: c.Status()})
}

func (c *Controller) failConnect(gen uint64, stage, reason string) {
	c.mu.Lock()
	if c.connectGen != gen || !isConnectingState(c.state) {
		c.mu.Unlock()
		return
	}
	stale := c.session
	c.session = nil
	c.mu.Unlock()

	// Tear down any partial activation from this attempt.
	if stale != nil {
		c.proxy.SetSession(nil)
		_ = stale.Close()
	}
	if err := sysproxy.Disable(); err != nil {
		log.Printf("sysproxy restore: %v", err)
	}
	_ = c.proxy.Stop()
	c.stopTunPump()
	c.tun.Deactivate()
	c.dns.RestoreOnDisconnect()

	c.mu.Lock()
	if c.connectGen != gen || !isConnectingState(c.state) {
		c.mu.Unlock()
		return
	}
	c.state = StateError
	c.stage = stage
	c.lastError = reason
	c.activeTransport = ""
	c.exitNode = ""
	c.sessionStartedAt = 0
	c.sessionVerified = false
	c.resumeToken = ""
	c.vpnIP = ""
	c.connectCancel = nil
	c.connectDone = nil
	c.mu.Unlock()

	c.emit(Event{Type: "state_changed", Payload: c.Status()})
}

// Disconnect safely cancels any in-flight attempt, waits for it to stop, then
// tears down the data plane. It is safe to call from any state.
func (c *Controller) Disconnect() error {
	c.mu.Lock()
	if c.state == StateDisconnected {
		c.mu.Unlock()
		return nil
	}
	wasConnecting := c.state == StateConnecting || c.state == StateReconnecting
	if isConnectingState(c.state) {
		wasConnecting = true
	}
	c.connectGen++
	cancel := c.connectCancel
	c.connectCancel = nil
	done := c.connectDone
	stale := c.session
	c.session = nil
	c.state = StateDisconnecting
	c.mu.Unlock()
	c.emit(Event{Type: "state_changed", Payload: c.Status()})

	if cancel != nil {
		cancel()
	}
	if stale != nil {
		c.proxy.SetSession(nil)
		_ = stale.Close()
	}
	if wasConnecting && done != nil {
		select {
		case <-done:
		case <-time.After(12 * time.Second):
			log.Printf("upnd: timed out waiting for connection attempt to stop")
		}
	}

	var cleanupErr string
	if err := sysproxy.Disable(); err != nil {
		cleanupErr = err.Error()
		log.Printf("sysproxy restore: %v", err)
	}
	_ = c.proxy.Stop()
	c.stopTunPump()
	c.tun.Deactivate()
	c.dns.RestoreOnDisconnect()

	c.mu.Lock()
	c.state = StateDisconnected
	c.stage = ""
	c.activeTransport = ""
	c.exitNode = ""
	c.endpoint = ""
	c.vpnIP = ""
	c.resumeToken = ""
	c.resumeSlot = 0
	c.sessionStartedAt = 0
	c.sessionVerified = false
	c.lastRTTMs = nil
	c.connectDone = nil
	c.lastError = cleanupErr
	c.mu.Unlock()

	c.emit(Event{Type: "state_changed", Payload: c.Status()})
	return nil
}

func (c *Controller) CancelConnect() error {
	c.mu.RLock()
	state := c.state
	c.mu.RUnlock()
	if state != StateConnecting && state != StateReconnecting {
		return errors.New("no active connection attempt to cancel")
	}
	return c.Disconnect()
}

// SetMode validates the requested mode before changing it. Switching while
// connected requires a reconnect so the previous data plane is fully torn down.
func (c *Controller) SetMode(target ConnectionMode) error {
	if target != ModeSystemProxy && target != ModeTUN {
		return fmt.Errorf("invalid mode %q", target)
	}
	c.mu.Lock()
	if isBusyState(c.state) {
		c.mu.Unlock()
		return fmt.Errorf("cannot change connection mode while %s; disconnect first", c.state)
	}
	changed := c.mode != target
	c.mode = target
	c.mu.Unlock()
	if changed {
		c.emit(Event{Type: "state_changed", Payload: c.Status()})
	}
	return nil
}

func (c *Controller) Metrics() MetricsSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	rx, tx := c.proxy.Stats()
	if c.tunPump != nil && c.session != nil {
		// TUN mode: the LocalProxy is not in the path; report the tun
		// channel counters of the active session instead.
		st := c.session.Stats()
		rx, tx = st.TunRxBytes, st.TunTxBytes
	}
	now := time.Now()
	var dlBPS, ulBPS uint64
	if !c.lastSampleTime.IsZero() {
		elapsed := now.Sub(c.lastSampleTime).Seconds()
		if elapsed > 0.1 {
			if rx >= c.lastRxBytes {
				dlBPS = uint64(float64(rx-c.lastRxBytes) / elapsed)
			}
			if tx >= c.lastTxBytes {
				ulBPS = uint64(float64(tx-c.lastTxBytes) / elapsed)
			}
		}
	}
	c.lastRxBytes = rx
	c.lastTxBytes = tx
	c.lastSampleTime = now

	var dur int64
	if IsOperational(c.state) && c.sessionStartedAt > 0 {
		dur = time.Now().Unix() - c.sessionStartedAt
	}
	return MetricsSnapshot{
		RTTMs:               c.lastRTTMs,
		DownloadBPS:         dlBPS,
		UploadBPS:           ulBPS,
		SessionDurationSecs: dur,
		PacketLossPct:       0,
		ActiveTransport:     c.activeTransport,
		RxBytes:             rx,
		TxBytes:             tx,
	}
}

func (c *Controller) Profiles() *profile.Store { return c.profiles }
func (c *Controller) DNS() *dns.Manager        { return c.dns }
func (c *Controller) TUN() *tunnel.Manager     { return c.tun }
func (c *Controller) Mode() ConnectionMode {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.mode
}

func (c *Controller) RunDiagnostics() []DiagnosticCheck {
	checks := []DiagnosticCheck{
		{
			Name:   "core_runtime",
			Passed: true,
			Detail: fmt.Sprintf("upnd active (%s/%s)", runtime.GOOS, runtime.GOARCH),
		},
		{
			Name:   "dns_configuration",
			Passed: dns.Validate(c.dns.Get().Effective) == nil,
			Detail: fmt.Sprintf("mode=%s primary_v4=%s", c.dns.Get().Effective.Mode, c.dns.Get().Effective.PrimaryV4),
		},
	}
	tunSt := c.tun.Status()
	tunDetail := fmt.Sprintf("driver=%v privileged=%v active=%v adapter=%s", tunSt.WintunAvailable, tunSt.IsAdmin, tunSt.Active, tunSt.AdapterName)
	if tunSt.Active && tunSt.IPv4CIDR != "" {
		tunDetail = fmt.Sprintf("active on %s (%s, mtu %d)", tunSt.AdapterName, tunSt.IPv4CIDR, tunSt.MTU)
	} else if tunSt.WintunAvailable && tunSt.IsAdmin {
		tunDetail += "; ready for TUN mode"
	} else if !tunSt.WintunAvailable {
		tunDetail += "; TUN driver missing"
	} else {
		tunDetail += "; process is not elevated/root"
	}
	checks = append(checks, DiagnosticCheck{
		Name:   "tun_readiness",
		Passed: tunSt.Active || (tunSt.WintunAvailable && tunSt.IsAdmin),
		Detail: tunDetail,
	})

	if p, ok := c.profiles.GetActive(); ok && len(p.ServerEndpoints) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		d, err := transport.ProbeEndpoint(ctx, p.ServerEndpoints[0])
		if err != nil {
			checks = append(checks, DiagnosticCheck{
				Name:   "endpoint_reachability",
				Passed: false,
				Detail: err.Error(),
			})
		} else {
			checks = append(checks, DiagnosticCheck{
				Name:    "endpoint_reachability",
				Passed:  true,
				Detail:  p.ServerEndpoints[0],
				Latency: d.Milliseconds(),
			})
		}
		mtuCtx, mtuCancel := context.WithTimeout(context.Background(), 4*time.Second)
		mtu, mtuErr := transport.PathMTU(mtuCtx, p.ServerEndpoints[0])
		mtuCancel()
		if mtu > 0 {
			checks = append(checks, DiagnosticCheck{
				Name:   "path_mtu",
				Passed: true,
				Detail: fmt.Sprintf("path MTU %d bytes", mtu),
			})
		} else if mtuErr != nil {
			checks = append(checks, DiagnosticCheck{
				Name:   "path_mtu",
				Passed: true,
				Detail: "path MTU unavailable: " + mtuErr.Error(),
			})
		}
	}

	status := c.Status()
	if IsOperational(status.State) && status.LocalProxyAddr != "" {
		egressCtx, egressCancel := context.WithTimeout(context.Background(), 6*time.Second)
		ip, latency, err := transport.EgressIP(egressCtx, status.LocalProxyAddr)
		egressCancel()
		if err != nil {
			checks = append(checks, DiagnosticCheck{
				Name:   "egress_ip",
				Passed: false,
				Detail: err.Error(),
			})
		} else {
			checks = append(checks, DiagnosticCheck{
				Name:    "egress_ip",
				Passed:  true,
				Detail:  ip,
				Latency: latency.Milliseconds(),
			})
		}
	}
	return checks
}
