package webrtc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/upn-network/upn/core/go/internal/transportiface"
)

// Transport implements transportiface.Transport on top of Dial: the controller
// and LocalProxy only see the interface, the WebRTC Direct session setup stays
// in this package.
type Transport struct {
	// Dial is the template for every session: Timeouts, IncludeLoopback,
	// InterfaceFilter and Now are copied from it. Per-session fields
	// (Endpoint, ClientID, Key, MTU, ResumeToken, Slot, OnStage) come from the
	// SessionConfig.
	Dial DialConfig
	// AttemptTimeout bounds one endpoint attempt. Default: AuthTimeout + 15 s.
	AttemptTimeout time.Duration
}

// NewTransport returns a Transport with the production defaults (loopback
// candidates excluded, default ICE timeouts).
func NewTransport() *Transport { return &Transport{} }

// Name is "webrtc".
func (t *Transport) Name() string { return transportiface.TransportWebRTC }

// Connect tries the configured endpoints in order and returns the first
// authenticated session. Stages are reported through cfg.OnStage.
func (t *Transport) Connect(ctx context.Context, cfg transportiface.SessionConfig) (transportiface.Session, error) {
	if len(cfg.Endpoints) == 0 {
		return nil, errors.New("webrtc: session config has no server endpoints")
	}
	key := cfg.Key
	if len(key) == 0 {
		if cfg.AuthToken == "" {
			return nil, errors.New("webrtc: session config has neither a credential key nor an auth token")
		}
		key = CredentialKey(cfg.AuthToken)
	}
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = 1100
	}
	authTimeout := cfg.AuthTimeout
	if authTimeout <= 0 {
		authTimeout = 15 * time.Second
	}
	attemptTimeout := t.AttemptTimeout
	if attemptTimeout <= 0 {
		attemptTimeout = authTimeout + 15*time.Second
	}
	// A pinned local interface (Android): the outer socket binds to the
	// interface's IPv4 address and pion gets a fixed interface list instead of
	// enumerating netlink (restricted on Android 11+).
	var localIP net.IP
	var fixedNet *FixedNet
	if li := cfg.LocalInterface; li != nil {
		ip := net.ParseIP(strings.TrimSpace(li.IPv4))
		if ip == nil || ip.To4() == nil {
			return nil, fmt.Errorf("webrtc: local interface %q has an invalid IPv4 address %q", li.Name, li.IPv4)
		}
		fn, err := NewFixedNet(li.Name, li.Index, li.MTU, ip)
		if err != nil {
			return nil, err
		}
		localIP = ip.To4()
		fixedNet = fn
	}
	var lastErr error
	for _, ep := range cfg.Endpoints {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		dcfg := t.Dial
		dcfg.Endpoint = Endpoint{Addr: ep.Address, Port: ep.Port, Fingerprint: ep.Fingerprint}
		dcfg.ClientID = cfg.ClientID
		dcfg.Key = key
		dcfg.MTU = mtu
		dcfg.ResumeToken = cfg.ResumeToken
		dcfg.Slot = cfg.Slot
		dcfg.AuthTimeout = authTimeout
		dcfg.OnStage = cfg.OnStage
		dcfg.ProtectFD = cfg.ProtectFD
		if localIP != nil {
			dcfg.LocalIP = localIP
			dcfg.Net = fixedNet
		}
		actx, cancel := context.WithTimeout(ctx, attemptTimeout)
		s, err := Dial(actx, dcfg)
		cancel()
		if err == nil {
			return &clientSession{s: s}, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, fmt.Errorf("webrtc: all %d endpoint(s) failed: %w", len(cfg.Endpoints), lastErr)
}

// clientSession adapts the WebRTC client Session to transportiface.Session.
type clientSession struct {
	s *Session
}

func (c *clientSession) Tun() transportiface.PacketChannel { return tunChannel{s: c.s} }

type tunChannel struct{ s *Session }

func (t tunChannel) Send(pkt []byte) error    { return t.s.SendTun(pkt) }
func (t tunChannel) OnPacket(fn func([]byte)) { t.s.OnTun(fn) }

func (c *clientSession) OpenStream(ctx context.Context, target string) (transportiface.Stream, error) {
	st, err := c.s.OpenStream(ctx, target)
	if err != nil {
		return nil, err
	}
	return st, nil
}

func (c *clientSession) Resolve(ctx context.Context, name string, qtype uint16) ([]net.IP, error) {
	reply, err := c.s.Resolve(ctx, name, qtype)
	if err != nil {
		return nil, err
	}
	if reply.RCode != 0 {
		return nil, fmt.Errorf("webrtc: dns rcode %d for %s", reply.RCode, name)
	}
	ips := make([]net.IP, 0, len(reply.Answers))
	for _, a := range reply.Answers {
		if ip := net.ParseIP(a.Data); ip != nil {
			ips = append(ips, ip)
		}
	}
	return ips, nil
}

func (c *clientSession) Probe(ctx context.Context) (transportiface.ProbeResult, error) {
	return c.s.Probe(ctx)
}

func (c *clientSession) Ping(ctx context.Context) (time.Duration, error) { return c.s.Ping(ctx) }

func (c *clientSession) Info() transportiface.SessionInfo { return c.s.Info() }

func (c *clientSession) Stats() transportiface.Stats { return c.s.Stats() }

func (c *clientSession) Done() <-chan struct{} { return c.s.Done() }

func (c *clientSession) Close() error { return c.s.Close() }
