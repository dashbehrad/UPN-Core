package controller

import (
	"context"
	"errors"
	"fmt"
	"log"
	"runtime"
	"sync"
	"time"

	"github.com/upn-network/upn/core/go/internal/clienthello"
	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/desync"
	"github.com/upn-network/upn/core/go/internal/desynctun"
	"github.com/upn-network/upn/core/go/internal/dns"
	"github.com/upn-network/upn/core/go/internal/netmemory"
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
	StateReconnecting  ConnectionState = "Reconnecting"
	StateDisconnecting ConnectionState = "Disconnecting"
	StateError         ConnectionState = "Error"

	// StateConnected is the pre-WebRTC "connected" state. The legacy UPN1
	// transports that reported it were removed in M8; the constant is kept so
	// stored snapshots and UI models that name it still parse.
	StateConnected ConnectionState = "Connected"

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
	// ModeDesync is the spoofdpi-style DPI bypass (UPN 2.0): the OS TUN
	// adapter feeds a user-space stack (internal/desynctun) whose TCP
	// connections are opened by the desync dialer. It does not use the VPN
	// server. It is the default on Windows and Android.
	ModeDesync ConnectionMode = "desync"
)

// transportWebRCTTUN is ActiveTransport while TUN mode runs on the WebRTC
// tun channel (plan §8: System Proxy mode reports "webrtc", TUN mode reports
// "webrtc_tun").
const transportWebRCTTUN = "webrtc_tun"

// TransportWebRTC is the only transport since M8: the upn://v2 WebRTC Direct
// data plane. The legacy "tcp"/"wss" UPN1 transports were removed.
const TransportWebRTC = "webrtc"

type StatusSnapshot struct {
	State            ConnectionState `json:"state"`
	Stage            string          `json:"stage,omitempty"`
	ActiveProfileID  string          `json:"active_profile_id"`
	Mode             ConnectionMode  `json:"mode"`
	Transport        string          `json:"transport"`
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
	// FallbackReason is set when TUN mode was requested (it is the default)
	// but the TUN adapter could not be activated and the session came up in
	// System Proxy mode instead.
	FallbackReason string `json:"fallback_reason,omitempty"`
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
	stage          string
	session        transportiface.Session
	resumeToken    string
	resumeSlot     uint8
	reconnects     uint64
	endpoint       string
	vpnIP          string
	fallbackReason string
	probeTimeout   time.Duration
	// slotPicker chooses the credential slot of a fresh connect (nil: random
	// per connect, see pickInitialSlot). Tests pin it to make the slot
	// deterministic.
	slotPicker func() int

	webrtcTransport transportiface.Transport

	// memory is the per-network endpoint memory (learned success rate and
	// latency per server endpoint); nil when endpoint memory is disabled.
	memory *netmemory.Memory
	// endpointLock is the user's endpoint lock ("8443", "203.0.113.5:8443"),
	// "" for automatic ordering. It is persisted in the memory file.
	endpointLock string
	// clientHello is the user's DTLS ClientHello mimicry profile ("auto",
	// "chrome", "firefox", "off"); "" means "auto". It is persisted in the
	// memory file next to the endpoint lock.
	clientHello string

	// tunPump is set while TUN mode is active: it moves packets between the
	// OS TUN adapter (owned by c.tun) and c.session's tun channel.
	tunPump *tunPump

	// desyncRunner is set while Desync mode is active: it is the user-space
	// TCP/IP stack between the OS TUN adapter (owned by c.tun) and the desync
	// dialer.
	desyncRunner *desynctun.Runner
	// desyncCfg is the Desync configuration (mode, split mode, fake SNI, TTL)
	// used by the next Desync connection. It is persisted in the memory file.
	desyncCfg desync.Config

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
	c := &Controller{
		state: StateDisconnected,
		// Desync is the default on Windows and Android, TUN elsewhere; a mode
		// the user chose is loaded from the memory file below.
		mode:      defaultConnectionMode(runtime.GOOS),
		splitMode: splittunnel.ModeAll,
		profiles:  profile.NewStore(),
		dns:       dns.NewManager(),
		proxy:     transport.NewLocalProxy(),
		tun:       tunnel.NewManager(),
		subs:      make(map[chan Event]struct{}),

		desyncCfg:       desync.DefaultConfigForGOOS(runtime.GOOS),
		probeTimeout:    defaultProbeTimeout,
		webrtcTransport: webrtc.NewTransport(),
	}
	if !netmemory.Disabled() {
		c.memory = netmemory.Open(netmemory.DefaultPath())
		if stored := c.memory.ClientHello(); stored != "" {
			if norm, err := clienthello.Normalize(stored); err == nil {
				c.clientHello = norm
				if wt, ok := c.webrtcTransport.(*webrtc.Transport); ok {
					wt.ClientHelloProfile = norm
				}
			} else {
				log.Printf("controller: ignoring stored ClientHello profile %q: %v", stored, err)
			}
		}
		// The mode the user chose wins over the platform default; an unknown
		// stored value (an older or newer version's mode) is ignored.
		if stored := c.memory.Mode(); stored != "" {
			switch m := ConnectionMode(stored); m {
			case ModeSystemProxy, ModeTUN, ModeDesync:
				c.mode = m
			default:
				log.Printf("controller: ignoring stored connection mode %q", stored)
			}
		}
		if stored := c.memory.Desync(); stored != nil {
			cfg := stored.Normalize()
			if err := cfg.Validate(); err == nil {
				c.desyncCfg = cfg
			} else {
				log.Printf("controller: ignoring stored desync settings: %v", err)
			}
		}
	}
	return c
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
	mode := c.effectiveModeLocked()
	// Desync mode runs on its own data plane, not on the WebRTC session: while
	// it is operational Status reports transport "desync" so the UIs do not
	// show a WebRTC session that does not exist. Every other state and mode
	// keeps the only WebRTC transport.
	transport := TransportWebRTC
	if mode == ModeDesync && IsOperational(c.state) && c.activeTransport == transportDesync {
		transport = TransportDesync
	}
	return StatusSnapshot{
		State:            c.state,
		Stage:            c.stage,
		ActiveProfileID:  activeID,
		Mode:             mode,
		Transport:        transport,
		SplitMode:        c.splitModeOrDefault(),
		SplitSelected:    append([]string(nil), c.splitSelected...),
		ActiveTransport:  c.activeTransport,
		ExitNode:         c.exitNode,
		SessionStartedAt: c.sessionStartedAt,
		LocalProxyAddr:   c.proxy.Addr(),
		LastError:        c.lastError,
		SessionVerified:  c.sessionVerified,
		Endpoint:         c.endpoint,
		FallbackReason:   c.fallbackReason,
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
			// Desync mode does not use the VPN server, so a profile that does
			// not exist is not an error there: the connection needs none.
			if c.mode != ModeDesync {
				c.mu.Unlock()
				return err
			}
			log.Printf("controller: desync connect: ignoring profile %q: %v", profileID, err)
		}
	}
	activeProfile, ok := c.profiles.GetActive()
	if !ok && c.mode != ModeDesync {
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
	c.fallbackReason = ""
	stale := c.session
	c.session = nil
	c.resumeToken = ""
	c.resumeSlot = 0
	c.reconnects = 0
	stalePump := c.tunPump
	c.tunPump = nil
	staleRunner := c.desyncRunner
	c.desyncRunner = nil
	mode := c.mode
	splitMode, splitSelected := c.splitModeOrDefault(), append([]string(nil), c.splitSelected...)
	c.mu.Unlock()
	if stalePump != nil {
		stalePump.Close()
	}
	if staleRunner != nil {
		_ = staleRunner.Close()
	}
	if stale != nil {
		c.proxy.SetSession(nil)
		_ = stale.Close()
	}
	c.proxy.SetSplit(splitMode, splitSelected)

	c.emit(Event{Type: "state_changed", Payload: c.Status()})

	go c.performConnect(ctx, gen, done, activeProfile, mode)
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

// Transport returns the transport of the next connection. Since M8 the only
// transport is "webrtc" (WebRTC Direct, upn://v2 profiles).
func (c *Controller) Transport() string {
	return TransportWebRTC
}

// SetTransport accepts only "webrtc". The legacy "tcp"/"wss" transports were
// removed in M8; asking for them returns an error naming the replacement.
func (c *Controller) SetTransport(mode string) error {
	if mode == TransportWebRTC {
		return nil
	}
	return fmt.Errorf("transport %q was removed: UPN now uses WebRTC only (upn://v2 profiles); reissue your profile from the server", mode)
}

// stillConnecting reports whether gen is still the live connection attempt.
func (c *Controller) stillConnecting(gen uint64) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.connectGen == gen && isConnectingState(c.state)
}

func (c *Controller) performConnect(ctx context.Context, gen uint64, done chan struct{}, p config.CanonicalProfile, mode ConnectionMode) {
	defer close(done)

	if ctx.Err() != nil || !c.stillConnecting(gen) {
		return
	}
	if mode == ModeDesync {
		// Desync mode does not use the VPN server: no profile is needed and
		// none is validated.
		c.performConnectDesync(ctx, gen, done, mode)
		return
	}
	// Only WebRTC Direct (upn://v2) profiles exist since M8. A v1 profile has
	// no WebRTC endpoints, server identity or signature: refuse it with the
	// migration message instead of pretending to connect.
	if p.WebRTC == nil {
		c.failConnect(gen, StageProfileInvalid, config.LegacyProfileMessage)
		return
	}
	// Review M5: a profile loaded earlier can have expired since, and the
	// controller is also reachable with profiles that did not come through
	// the store. Validate the whole profile (expiry, endpoints, signature
	// shape) before opening any socket, and report a distinct stage.
	if err := config.ValidateProfile(&p); err != nil {
		c.failConnect(gen, StageProfileInvalid, err.Error())
		return
	}
	c.performConnectWebRTC(ctx, gen, p, mode)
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
	c.stopDesyncRunner()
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
	c.fallbackReason = ""
	c.connectCancel = nil
	c.connectDone = nil
	c.mu.Unlock()

	c.emit(Event{Type: "state_changed", Payload: c.Status()})
}

// failReconnect ends the reconnect loop when retrying cannot succeed (a
// permanent AUTH rejection: unknown, revoked or expired client, changed
// credentials). It tears down the TUN pump, adapter, proxy and DNS exactly
// like failConnect, but starts from StateReconnecting, which failConnect
// deliberately ignores (M9).
func (c *Controller) failReconnect(gen uint64, stage, reason string) {
	c.mu.Lock()
	if c.connectGen != gen || c.state != StateReconnecting {
		c.mu.Unlock()
		return
	}
	stale := c.session
	c.session = nil
	c.mu.Unlock()

	if stale != nil {
		c.proxy.SetSession(nil)
		_ = stale.Close()
	}
	if err := sysproxy.Disable(); err != nil {
		log.Printf("sysproxy restore: %v", err)
	}
	_ = c.proxy.Stop()
	c.stopTunPump()
	c.stopDesyncRunner()
	c.tun.Deactivate()
	c.dns.RestoreOnDisconnect()

	c.mu.Lock()
	if c.connectGen != gen || c.state != StateReconnecting {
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
	c.fallbackReason = ""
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
	c.stopDesyncRunner()
	c.tun.Deactivate()
	c.dns.RestoreOnDisconnect()

	c.mu.Lock()
	c.state = StateDisconnected
	c.stage = ""
	c.activeTransport = ""
	c.exitNode = ""
	c.endpoint = ""
	c.vpnIP = ""
	c.fallbackReason = ""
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
	if target != ModeSystemProxy && target != ModeTUN && target != ModeDesync {
		return fmt.Errorf("invalid mode %q", target)
	}
	c.mu.Lock()
	if isBusyState(c.state) {
		c.mu.Unlock()
		return fmt.Errorf("cannot change connection mode while %s; disconnect first", c.state)
	}
	changed := c.mode != target
	c.mode = target
	memory := c.memory
	c.mu.Unlock()
	// The user's explicit choice is remembered across restarts. A failed save
	// is logged, not returned: it must not stop the mode from changing.
	if memory != nil {
		if err := memory.SetMode(string(target)); err != nil {
			log.Printf("controller: saving connection mode: %v", err)
		}
	}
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
	} else if c.desyncRunner != nil {
		// Desync mode: the LocalProxy is not in the path either; report the
		// user-space stack counters (rx is what came back from the internet,
		// tx what the applications sent).
		st := c.desyncRunner.Stats()
		rx, tx = st.RxBytes, st.TxBytes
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
	return c.effectiveModeLocked()
}

// effectiveModeLocked is the mode the data plane is actually using: the
// requested mode, except while a TUN session fell back to System Proxy
// (fallbackReason set). The requested preference (c.mode) is kept so the next
// connect tries TUN again.
func (c *Controller) effectiveModeLocked() ConnectionMode {
	if c.mode == ModeTUN && c.fallbackReason != "" {
		return ModeSystemProxy
	}
	return c.mode
}

// PingResult is the outcome of a live ping to the VPN server over the active
// session (the "ping" IPC operation and the Android/desktop Ping button).
type PingResult struct {
	OK     bool   `json:"ok"`
	RTTMs  int64  `json:"rtt_ms"`
	Target string `json:"target,omitempty"`
	Via    string `json:"via,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Ping measures a real round trip to the VPN server on the active session:
// three ctrl-channel ping/pong probes, best RTT in milliseconds. The measured
// value also replaces the RTT shown by Metrics. When no session is up it
// returns OK=false with the reason instead of guessing.
func (c *Controller) Ping() PingResult {
	c.mu.RLock()
	sess := c.session
	state := c.state
	endpoint := c.endpoint
	mode := c.effectiveModeLocked()
	c.mu.RUnlock()
	if sess == nil || !IsOperational(state) {
		// Desync mode has no VPN session to probe: say so instead of
		// reporting a misleading "not connected".
		if mode == ModeDesync && IsOperational(state) {
			return PingResult{OK: false, Detail: "desync mode has no VPN session", Target: endpoint}
		}
		return PingResult{OK: false, Detail: "not connected", Target: endpoint}
	}
	var best time.Duration
	var lastErr error
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		rtt, err := sess.Ping(ctx)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		if best == 0 || rtt < best {
			best = rtt
		}
	}
	if best == 0 {
		detail := "ping timed out"
		if lastErr != nil {
			detail = lastErr.Error()
		}
		return PingResult{OK: false, Target: endpoint, Via: "control", Detail: detail}
	}
	ms := int64((best + time.Millisecond/2) / time.Millisecond)
	if ms < 1 {
		ms = 1
	}
	c.mu.Lock()
	c.lastRTTMs = &ms
	c.mu.Unlock()
	return PingResult{OK: true, RTTMs: ms, Target: endpoint, Via: "control"}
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
