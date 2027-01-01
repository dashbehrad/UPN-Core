package webrtc

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/upn-network/upn/core/go/internal/clienthello"
	"github.com/upn-network/upn/core/go/internal/netmemory"
	"github.com/upn-network/upn/core/go/internal/smarttun"
	"github.com/upn-network/upn/core/go/internal/transportiface"
)

// MimicryEnv is the legacy on/off switch of the DTLS ClientHello mimicry
// (see clienthello.LegacyMimicryEnv): "0", "off", "false" or "no" forces the
// profile "off". New code sets the family with clienthello.Env
// (UPN_DTLS_CLIENTHELLO) or Transport.ClientHelloProfile.
const MimicryEnv = clienthello.LegacyMimicryEnv

// Transport implements transportiface.Transport on top of Dial: the controller
// and LocalProxy only see the interface, the WebRTC Direct session setup stays
// in this package.
type Transport struct {
	// Dial is the template for every session: Timeouts, IncludeLoopback,
	// InterfaceFilter, DTLSMimicry and Now are copied from it. Per-session
	// fields (Endpoint, ClientID, Key, MTU, ResumeToken, Slot, OnStage) come
	// from the SessionConfig.
	Dial DialConfig
	// AttemptTimeout bounds one endpoint attempt. Default: AuthTimeout + 15 s.
	AttemptTimeout time.Duration
	// EndpointStagger is how long Connect waits for one endpoint before it
	// starts the next endpoint alongside it (M7). A filtered port (packets
	// dropped, no ICMP error) never fails fast: without staggering, a blocked
	// 443 costs a full AuthTimeout before the alternate 8443 is tried. With
	// staggering, the next endpoint starts after EndpointStagger and the first
	// session that authenticates wins; the others are cancelled. Zero means
	// the default (2 s); a negative value disables staggering (the next
	// endpoint starts only after the previous attempt returned an error).
	// Concurrent attempts use different credential slots, so at most
	// CredentialSlots attempts run at once.
	EndpointStagger time.Duration
	// Memory, when set, remembers which endpoint works on each network and
	// orders the endpoints of the profile accordingly (last winner first,
	// cooling endpoints last). It also makes the stagger and the per-attempt
	// timeout adaptive: 2x and 4x the endpoint's EMA latency, bounded (see
	// netmemory.Stagger and netmemory.AttemptTimeout). Every attempt outcome
	// is recorded back into it: success with the handshake latency, failure
	// on error or timeout. nil disables learning and keeps the profile order.
	Memory *netmemory.Memory
	// NetworkKey names the network bucket the memory belongs to (for example
	// "wlan0:192.168.1.1"). Empty means netmemory.CurrentNetwork() at connect
	// time.
	NetworkKey string
	// EndpointLock forces one server endpoint ("8443", "203.0.113.5" or
	// "203.0.113.5:8443"). It is strict: only a matching endpoint is tried,
	// with no fallback to the others. Empty means automatic ordering.
	// NewTransport fills it from UPN_ENDPOINT_LOCK; the controller sets it
	// from the user's setting.
	EndpointLock string
	// ClientHelloProfile selects the browser family of the mimicked DTLS
	// ClientHello ("auto", "chrome", "firefox", "off"; see
	// internal/clienthello). Empty means auto. NewTransport fills it from the
	// environment (UPN_DTLS_CLIENTHELLO, or the legacy UPN_WEBRTC_DTLS_MIMICRY
	// switch); the controller, mobile and tests set it from the user's
	// setting. It is applied to Dial in Connect.
	ClientHelloProfile string
	// SmartTun, when non-nil and not resolved to "off", turns every dial of
	// this transport into Smart TUN: the outer UDP socket is wrapped by the
	// smarttun shaper (DTLS handshake fragmentation, optional reverse order,
	// low-TTL fake ClientHello, junk datagrams) and the DTLS handshake MTU is
	// set to SmartTun.HandshakeMTU. Nil is plain TUN mode. It is applied to
	// Dial in Connect; the controller sets it from the user's Smart TUN
	// settings while the connection mode is Smart TUN.
	SmartTun *smarttun.Config
}

// NewTransport returns a Transport with the production defaults (loopback
// candidates excluded, default ICE timeouts, DTLS ClientHello mimicry on with
// the profile from UPN_DTLS_CLIENTHELLO / UPN_WEBRTC_DTLS_MIMICRY, default
// "auto": a random captured Chrome or Firefox hello per session).
func NewTransport() *Transport {
	t := &Transport{}
	profile := clienthello.FromEnv()
	t.ClientHelloProfile = profile
	t.Dial.ClientHelloProfile = profile
	t.Dial.DTLSMimicry = profile != clienthello.Off
	if v := strings.TrimSpace(os.Getenv(netmemory.LockEnv)); v != "" {
		if norm, err := netmemory.NormalizeLock(v); err == nil {
			t.EndpointLock = norm
		} else {
			log.Printf("webrtc: ignoring invalid %s=%q: %v", netmemory.LockEnv, v, err)
		}
	}
	return t
}

// Name is "webrtc".
func (t *Transport) Name() string { return transportiface.TransportWebRTC }

// Connect tries the configured endpoints and returns the first authenticated
// session. Stages are reported through cfg.OnStage. With several endpoints,
// the next one starts EndpointStagger after the previous one if it has not
// failed or connected yet (see Transport.EndpointStagger); each attempt uses a
// different credential slot and the winning session reports the slot it used
// in Info().Slot.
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
	if mtu <= 0 {
		mtu = DefaultProfileMTU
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

	// Endpoint memory: on this network, try the endpoint that won last time
	// first; a strict endpoint lock narrows the list to the locked endpoint.
	network := strings.TrimSpace(t.NetworkKey)
	if network == "" {
		network = netmemory.CurrentNetwork()
	}
	endpoints := applyEndpointMemory(t.Memory, network, t.EndpointLock, cfg.Endpoints)
	n := len(endpoints)
	stagger := t.EndpointStagger
	if stagger == 0 {
		stagger = netmemory.DefaultStagger
		if t.Memory != nil && n > 0 {
			// Adaptive stagger: wait 2x the preferred endpoint's EMA latency
			// (bounded to 0.7..2.5 s) before racing the next endpoint, so a
			// fast endpoint is not raced needlessly and a slow one is not
			// waited on for a full attempt timeout.
			stagger = t.Memory.Stagger(network, endpointKey(endpoints[0]))
		}
	}
	if n == 1 {
		stagger = -1
	}
	// M7: exactly one attempt at a time may present the resume token. The
	// server rotates the token on the first claim, so two staggered attempts
	// carrying the same token would race: one claims the old lease and the
	// other misses and allocates a fresh one, and whichever authenticates
	// first wins. With a resume token the endpoints are therefore tried
	// sequentially (the token is still valid for the next endpoint when an
	// attempt never reached the server). A fresh connect, with no token to
	// protect, keeps the staggered failover.
	if cfg.ResumeToken != "" {
		stagger = -1
	}

	results := make(chan dialAttemptResult, n)
	cancels := make([]context.CancelFunc, n)
	start := func(i int) {
		ep := endpoints[i]
		dcfg := t.Dial
		if p := t.ClientHelloProfile; p != "" {
			// The transport's profile is authoritative: "off" disables the
			// mimicry even when the Dial template was built with it on.
			dcfg.ClientHelloProfile = p
			dcfg.DTLSMimicry = p != clienthello.Off
		}
		dcfg.Endpoint = Endpoint{Addr: ep.Address, Port: ep.Port, Fingerprint: ep.Fingerprint}
		dcfg.ClientID = cfg.ClientID
		dcfg.Key = key
		dcfg.MTU = mtu
		dcfg.ResumeToken = cfg.ResumeToken
		// Concurrent attempts must use distinct credential slots: the listener
		// keys sessions by the server ufrag, which is derived from (client, key,
		// window, slot). Two attempts on the same slot would collide on its ufrag
		// table and the second STUN would be dropped as a duplicate.
		dcfg.Slot = (cfg.Slot + i) % CredentialSlots
		dcfg.AuthTimeout = authTimeout
		dcfg.OnStage = cfg.OnStage
		dcfg.ProtectFD = cfg.ProtectFD
		if localIP != nil {
			dcfg.LocalIP = localIP
			dcfg.Net = fixedNet
		}
		// Smart TUN: the shaper and the DTLS handshake MTU are applied by
		// Dial from DialConfig.SmartTun. The controller (and mobile) set it
		// on the transport only while Smart TUN is the active mode; nil
		// keeps the dial plain TUN.
		dcfg.SmartTun = t.SmartTun
		attempt := attemptTimeout
		epKey := endpointKey(ep)
		if t.Memory != nil {
			// Adaptive timeout: an endpoint with a known fast handshake gets
			// a shorter attempt budget, so a blocked port fails over sooner.
			if a := t.Memory.AttemptTimeout(network, epKey, attemptTimeout); a > 0 && a < attempt {
				attempt = a
			}
		}
		actx, cancel := context.WithTimeout(ctx, attempt)
		cancels[i] = cancel
		go func() {
			started := time.Now()
			s, err := Dial(actx, dcfg)
			if t.Memory != nil {
				switch {
				case err == nil:
					t.Memory.RecordSuccess(network, epKey, time.Since(started))
				case ctx.Err() != nil || errors.Is(actx.Err(), context.Canceled):
					// The connect was cancelled or another endpoint won the
					// race: not a failure of this endpoint.
				default:
					recordEndpointFailure(t.Memory, network, epKey)
				}
			}
			results <- dialAttemptResult{idx: i, s: s, err: err}
		}()
	}
	cancelAll := func() {
		for _, c := range cancels {
			if c != nil {
				c()
			}
		}
	}

	timer := time.NewTimer(time.Hour)
	if !timer.Stop() {
		<-timer.C
	}
	defer timer.Stop()
	var timerC <-chan time.Time
	arm := func(started, active int) {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		if stagger > 0 && started < n && active < CredentialSlots {
			timer.Reset(stagger)
			timerC = timer.C
		} else {
			timerC = nil
		}
	}

	started, active, completed := 0, 0, 0
	start(0)
	started, active = 1, 1
	arm(started, active)
	var lastErr error
	for {
		select {
		case r := <-results:
			completed++
			active--
			if r.err == nil {
				// First session that authenticated wins; cancel the rest and
				// close every other session that finished or finishes now:
				// a live loser would keep an ICE/DTLS session and a lease on
				// the server that nobody uses (M7).
				cancelAll()
				drainAttempts(results, started-completed)
				return &clientSession{s: r.s}, nil
			}
			lastErr = r.err
			if err := ctx.Err(); err != nil {
				cancelAll()
				drainAttempts(results, started-completed)
				return nil, err
			}
			// A failed attempt frees its slot: start the next endpoint at once.
			if started < n && active < CredentialSlots {
				start(started)
				started++
				active++
			}
			if completed == n {
				return nil, fmt.Errorf("webrtc: all %d endpoint(s) failed: %w", n, lastErr)
			}
			arm(started, active)
		case <-timerC:
			timerC = nil
			if started < n && active < CredentialSlots {
				start(started)
				started++
				active++
			}
			arm(started, active)
		case <-ctx.Done():
			// Cancel every attempt and drain the results: an attempt that
			// authenticated just before the cancel arrived still hands back
			// a live session, which must be closed, not dropped (M7).
			cancelAll()
			drainAttempts(results, started-completed)
			return nil, ctx.Err()
		}
	}
}

// dialAttemptResult is the outcome of one endpoint attempt.
type dialAttemptResult struct {
	idx int
	s   *Session
	err error
}

// drainAttempts reads pending attempt results and closes every session that
// succeeded. The winner of a race, or a session that authenticated while the
// connect was being cancelled, would otherwise stay alive with its ICE/DTLS
// state and server lease (M7). All attempts are already cancelled when this
// is called, so each pending Dial returns promptly.
func drainAttempts(results <-chan dialAttemptResult, pending int) {
	for i := 0; i < pending; i++ {
		if r := <-results; r.s != nil {
			_ = r.s.Close()
		}
	}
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
