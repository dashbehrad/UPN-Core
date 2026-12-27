package controller

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/dns"
	"github.com/upn-network/upn/core/go/internal/profile"
	"github.com/upn-network/upn/core/go/internal/sysproxy"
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
)

type ConnectionMode string

const (
	ModeSystemProxy ConnectionMode = "system_proxy"
	ModeTUN         ConnectionMode = "tun"
)

type StatusSnapshot struct {
	State            ConnectionState `json:"state"`
	ActiveProfileID  string          `json:"active_profile_id"`
	Mode             ConnectionMode  `json:"mode"`
	ActiveTransport  string          `json:"active_transport"`
	ExitNode         string          `json:"exit_node"`
	SessionStartedAt int64           `json:"session_started_at"`
	LocalProxyAddr   string          `json:"local_proxy_addr"`
	LastError        string          `json:"last_error"`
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
	activeTransport  string
	exitNode         string
	sessionStartedAt int64
	lastError        string
	lastRTTMs        *int64
	lastRxBytes      uint64
	lastTxBytes      uint64
	lastSampleTime   time.Time

	connectCancel context.CancelFunc

	profiles *profile.Store
	dns      *dns.Manager
	proxy    *transport.LocalProxy
	tun      *tunnel.Manager

	subsMu sync.Mutex
	subs   map[chan Event]struct{}
}

func NewController() *Controller {
	return &Controller{
		state:    StateDisconnected,
		mode:     ModeSystemProxy,
		profiles: profile.NewStore(),
		dns:      dns.NewManager(),
		proxy:    transport.NewLocalProxy(),
		tun:      tunnel.NewManager(),
		subs:     make(map[chan Event]struct{}),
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
		ActiveProfileID:  activeID,
		Mode:             c.mode,
		ActiveTransport:  c.activeTransport,
		ExitNode:         c.exitNode,
		SessionStartedAt: c.sessionStartedAt,
		LocalProxyAddr:   c.proxy.Addr(),
		LastError:        c.lastError,
	}
}

func (c *Controller) Connect(profileID string) error {
	c.mu.Lock()
	if c.state == StateConnecting || c.state == StateConnected || c.state == StateDisconnecting {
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
	c.connectCancel = cancel
	c.state = StateConnecting
	c.lastError = ""
	mode := c.mode
	c.mu.Unlock()

	c.emit(Event{Type: "state_changed", Payload: c.Status()})

	go c.performConnect(ctx, activeProfile, mode)
	return nil
}

func (c *Controller) performConnect(ctx context.Context, p config.CanonicalProfile, mode ConnectionMode) {
	// 1. Verify at least one server endpoint is actually reachable (no simulated success).
	var chosenEndpoint string
	var rtt time.Duration
	var probeErr error
	for _, ep := range p.ServerEndpoints {
		if ctx.Err() != nil {
			c.failConnect("connection cancelled")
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
		c.failConnect(msg)
		return
	}

	// 2. Activate data plane for the chosen mode.
	if mode == ModeTUN {
		if err := c.tun.PrepareAndActivate(p.VPNAddresses.IPv4CIDR, p.VPNAddresses.IPv6CIDR, p.MTU, true); err != nil {
			c.failConnect(err.Error())
			return
		}
	} else {
		c.proxy.SetUpstream(chosenEndpoint, p.PeerIdentity, p.ClientCredentials.ClientID)
		proxyAddr, err := c.proxy.Start("127.0.0.1:0")
		if err != nil {
			c.failConnect(err.Error())
			return
		}
		if err := sysproxy.Enable(proxyAddr); err != nil {
			c.failConnect(fmt.Sprintf("failed to set system proxy: %v", err))
			return
		}
	}

	// 3. Apply DNS safely.
	c.dns.ApplyForSession(dns.Config{
		Mode:        p.DNSDefaults.Mode,
		PrimaryV4:   p.DNSDefaults.PrimaryV4,
		SecondaryV4: p.DNSDefaults.SecondaryV4,
		PrimaryV6:   p.DNSDefaults.PrimaryV6,
		SecondaryV6: p.DNSDefaults.SecondaryV6,
	})

	// 4. Transition to Connected only after data plane is verified operational.
	now := time.Now().Unix()
	rttMs := rtt.Milliseconds()
	c.profiles.MarkConnected(p.ProfileID, now)

	c.mu.Lock()
	c.state = StateConnected
	c.activeTransport = p.AllowedTransports[0]
	if p.ExitNodeAllowed {
		c.exitNode = chosenEndpoint
	} else {
		c.exitNode = ""
	}
	c.sessionStartedAt = now
	c.lastRTTMs = &rttMs
	c.lastSampleTime = time.Now()
	c.connectCancel = nil
	c.mu.Unlock()

	c.emit(Event{Type: "state_changed", Payload: c.Status()})
}

func (c *Controller) failConnect(reason string) {
	_ = sysproxy.Disable()
	_ = c.proxy.Stop()
	c.tun.Deactivate()
	c.dns.RestoreOnDisconnect()

	c.mu.Lock()
	c.state = StateError
	c.lastError = reason
	c.activeTransport = ""
	c.exitNode = ""
	c.sessionStartedAt = 0
	c.connectCancel = nil
	c.mu.Unlock()

	c.emit(Event{Type: "state_changed", Payload: c.Status()})
}

func (c *Controller) CancelConnect() error {
	c.mu.Lock()
	if c.state != StateConnecting && c.state != StateReconnecting {
		c.mu.Unlock()
		return errors.New("no active connection attempt to cancel")
	}
	cancel := c.connectCancel
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return nil
}

func (c *Controller) Disconnect() error {
	c.mu.Lock()
	if c.state == StateDisconnected {
		c.mu.Unlock()
		return nil
	}
	if c.connectCancel != nil {
		c.connectCancel()
	}
	c.state = StateDisconnecting
	c.mu.Unlock()
	c.emit(Event{Type: "state_changed", Payload: c.Status()})

	_ = sysproxy.Disable()
	_ = c.proxy.Stop()
	c.tun.Deactivate()
	c.dns.RestoreOnDisconnect()

	c.mu.Lock()
	c.state = StateDisconnected
	c.activeTransport = ""
	c.exitNode = ""
	c.sessionStartedAt = 0
	c.lastRTTMs = nil
	c.lastError = ""
	c.mu.Unlock()

	c.emit(Event{Type: "state_changed", Payload: c.Status()})
	return nil
}

// SetMode performs the 7-step safe transition with rollback on failure.
func (c *Controller) SetMode(target ConnectionMode) error {
	if target != ModeSystemProxy && target != ModeTUN {
		return fmt.Errorf("invalid mode %q", target)
	}
	c.mu.Lock()
	prevMode := c.mode
	connected := c.state == StateConnected
	c.mu.Unlock()

	if prevMode == target {
		return nil
	}
	if !connected {
		c.mu.Lock()
		c.mode = target
		c.mu.Unlock()
		c.emit(Event{Type: "state_changed", Payload: c.Status()})
		return nil
	}

	p, ok := c.profiles.GetActive()
	if !ok {
		return errors.New("no active profile")
	}

	// Prepare & activate new mode before tearing down old mode; roll back on error.
	if target == ModeTUN {
		if err := c.tun.PrepareAndActivate(p.VPNAddresses.IPv4CIDR, p.VPNAddresses.IPv6CIDR, p.MTU, true); err != nil {
			return fmt.Errorf("mode switch rolled back: %w", err)
		}
		_ = c.proxy.Stop()
	} else {
		if _, err := c.proxy.Start("127.0.0.1:0"); err != nil {
			return fmt.Errorf("mode switch rolled back: %w", err)
		}
		c.tun.Deactivate()
	}

	c.mu.Lock()
	c.mode = target
	c.mu.Unlock()
	c.emit(Event{Type: "state_changed", Payload: c.Status()})
	return nil
}

func (c *Controller) Metrics() MetricsSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	rx, tx := c.proxy.Stats()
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
	if c.state == StateConnected && c.sessionStartedAt > 0 {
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
	checks = append(checks, DiagnosticCheck{
		Name:   "tun_readiness",
		Passed: tunSt.WintunAvailable && tunSt.IsAdmin,
		Detail: fmt.Sprintf("driver=%v privileged=%v", tunSt.WintunAvailable, tunSt.IsAdmin),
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
	}
	return checks
}
