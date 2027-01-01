package controller

import (
	"context"
	"fmt"
	"log"
	"net"
	"time"

	"github.com/upn-network/upn/core/go/internal/desync"
	"github.com/upn-network/upn/core/go/internal/desynctun"
	"github.com/upn-network/upn/core/go/tunnel"
)

// Stage and transport names reported in Desync mode.
const (
	// StageDesync is the stage of a running Desync session: the TUN adapter
	// is up and the user-space stack is relaying its packets.
	StageDesync = "desync"
	// StageTUNFailed is reported when the TUN adapter Desync mode needs
	// cannot be activated. Desync has no system-proxy fallback: the connect
	// attempt fails.
	StageTUNFailed = "tun_failed"
	// transportDesync is ActiveTransport while Desync mode is running.
	transportDesync = "desync"
)

// TransportDesync is the Transport reported by Status while Desync mode is
// operational: the data plane is the user-space stack and the desync dialer,
// not the WebRTC Direct session.
const TransportDesync = "desync"

// The TUN adapter of Desync mode: a point-to-point /30 whose gateway is
// on-link, so the adapter needs no external next hop. The adapter carries all
// IPv4 traffic of the machine (when the default route is enabled); the
// user-space stack answers for every destination.
const (
	desyncIPv4CIDR = "198.18.0.1/30"
	desyncGateway  = "198.18.0.2"
	desyncMTU      = 1280
)

// defaultConnectionMode is the connection mode used when the user has not
// chosen one. Desync (the spoofdpi-style DPI bypass) is the default on Windows
// and Android; TUN, the WebRTC data plane, stays the default elsewhere.
func defaultConnectionMode(goos string) ConnectionMode {
	switch goos {
	case "windows", "android":
		return ModeDesync
	default:
		return ModeTUN
	}
}

// DesyncConfig returns the Desync configuration (mode, split mode, fake SNI,
// TTL, DNS) used by the next Desync connection. It is never invalid: a zero
// or invalid stored configuration falls back to desync.DefaultConfigForGOOS.
func (c *Controller) DesyncConfig() desync.Config {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.desyncCfg
}

// SetDesyncConfig validates and stores the Desync configuration, in memory and
// in the endpoint memory file so it survives a restart. Like SetMode it is
// refused while a connection is active or being set up: the running stack
// keeps the settings it started with.
func (c *Controller) SetDesyncConfig(cfg desync.Config) error {
	norm := cfg.Normalize()
	if err := norm.Validate(); err != nil {
		return err
	}
	c.mu.Lock()
	if isBusyState(c.state) {
		c.mu.Unlock()
		return fmt.Errorf("cannot change desync settings while %s; disconnect first", c.state)
	}
	c.desyncCfg = norm
	memory := c.memory
	c.mu.Unlock()
	if memory != nil {
		stored := norm
		if err := memory.SetDesync(&stored); err != nil {
			log.Printf("controller: saving desync settings: %v", err)
		}
	}
	return nil
}

// stopDesyncRunner closes the Desync user-space stack, if one is running. The
// adapter itself is closed by c.tun.Deactivate().
func (c *Controller) stopDesyncRunner() {
	c.mu.Lock()
	r := c.desyncRunner
	c.desyncRunner = nil
	c.mu.Unlock()
	if r != nil {
		_ = r.Close()
	}
}

// performConnectDesync brings up Desync mode: it activates the TUN adapter,
// starts the user-space stack on it (with the desync dialer for TCP and a
// bypassing UDP dialer) and publishes DataPlaneOperational. There is no VPN
// session and no system-proxy fallback: when the adapter cannot be activated
// the attempt fails with StageTUNFailed.
func (c *Controller) performConnectDesync(ctx context.Context, gen uint64, done chan struct{}, mode ConnectionMode) {
	c.mu.RLock()
	cfg := c.desyncCfg.Normalize()
	c.mu.RUnlock()
	if err := cfg.Validate(); err != nil {
		c.failConnect(gen, StageDataPlaneFailed, fmt.Sprintf("desync: invalid configuration: %v", err))
		return
	}

	dev, err := c.tun.Activate(tunnel.Config{
		IPv4CIDR:     desyncIPv4CIDR,
		Gateway:      desyncGateway,
		MTU:          desyncMTU,
		DNS:          []string{cfg.DNS},
		DefaultRoute: c.tun.DefaultRoute(),
		AdapterName:  "",
	})
	if err != nil {
		if ctx.Err() != nil || !c.stillConnecting(gen) {
			// Cancelled while the adapter was coming up: clean up and leave
			// the state to Disconnect.
			c.tun.Deactivate()
			return
		}
		c.failConnect(gen, StageTUNFailed, fmt.Sprintf("desync: activating the TUN adapter failed: %v", err))
		return
	}
	if ctx.Err() != nil || !c.stillConnecting(gen) {
		c.tun.Deactivate()
		return
	}

	// The adapter now owns the default route, so the sockets of the upstream
	// dials must be bound to the physical interface: without the bind they
	// would be routed back into the adapter and the stack would dial itself.
	// control is nil when no physical interface could be found; the detail
	// says why and the dials then fail instead of looping.
	adapterName := ""
	if dev != nil {
		adapterName = dev.Name()
	}
	control, detail := bypassTUN(adapterName)
	if control == nil {
		log.Printf("upn: desync: %s; upstream connections are not bound to the physical interface", detail)
	} else {
		log.Printf("upn: desync: %s", detail)
	}

	// TCP: the desync dialer, whose first ClientHello write is sent with the
	// configured strategy. Its underlying dialer carries the bypass bind.
	tcpDialer := desync.NewDialer(cfg)
	if tcpDialer.Dialer != nil {
		tcpDialer.Dialer.Control = control
	}
	// UDP: a plain socket (DNS, non-QUIC UDP) that also bypasses the adapter.
	udpDialer := &net.Dialer{Timeout: 10 * time.Second, Control: control}

	runner, err := desynctun.Start(desynctun.Options{
		Device: dev,
		MTU:    desyncMTU,
		Config: cfg,
		Dial:   tcpDialer.DialContext,
		DialUDP: func(ctx context.Context, address string) (net.Conn, error) {
			return udpDialer.DialContext(ctx, "udp", address)
		},
		Logger: log.Printf,
	})
	if err != nil {
		c.tun.Deactivate()
		if ctx.Err() != nil || !c.stillConnecting(gen) {
			return
		}
		c.failConnect(gen, StageDataPlaneFailed, fmt.Sprintf("desync: starting the user-space stack failed: %v", err))
		return
	}

	now := time.Now().Unix()
	c.mu.Lock()
	if c.connectGen != gen || !isConnectingState(c.state) {
		c.mu.Unlock()
		_ = runner.Close()
		c.tun.Deactivate()
		return
	}
	c.state = StateDataPlaneOperational
	c.stage = StageDesync
	c.activeTransport = transportDesync
	c.exitNode = ""
	c.endpoint = ""
	c.vpnIP = ""
	c.session = nil
	c.tunPump = nil
	c.desyncRunner = runner
	c.fallbackReason = ""
	c.resumeToken = ""
	c.resumeSlot = 0
	c.sessionStartedAt = now
	c.lastRTTMs = nil
	c.lastProbeRTTMs = nil
	c.sessionVerified = false
	c.lastSampleTime = time.Now()
	c.connectDone = nil
	c.mu.Unlock()
	c.emit(Event{Type: "state_changed", Payload: c.Status()})
}
