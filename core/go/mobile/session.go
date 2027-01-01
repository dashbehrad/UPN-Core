package mobile

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/upn-network/upn/core/go/internal/clienthello"
	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/netmemory"
	"github.com/upn-network/upn/core/go/internal/smarttun"
	"github.com/upn-network/upn/core/go/internal/transportiface"
	"github.com/upn-network/upn/core/go/internal/webrtc"
)

const (
	// defaultProbeTimeout bounds the in-tunnel probe before the session is
	// reported as data_plane_operational (same as the controller's default).
	defaultProbeTimeout = 5 * time.Second
	// defaultAuthTimeout is the AUTH round-trip budget of one dial attempt.
	defaultAuthTimeout = 15 * time.Second
	// streamOpenTimeout bounds OpenStream.
	streamOpenTimeout = 30 * time.Second
	// resumeTimeout bounds one DNS resolve.
	resolveTimeout = 10 * time.Second
	// defaultPingTimeout bounds Session.Ping when the caller passes a
	// non-positive timeoutMs.
	defaultPingTimeout = 4 * time.Second
	// maxPingTimeout caps Session.Ping so a large timeoutMs cannot hang the
	// Android UI thread's bridge call.
	maxPingTimeout = 10 * time.Second
)

// reconnectBackoff is the delay before each reconnect attempt; the last value
// repeats (same sequence as the controller's reconnect loop).
var reconnectBackoff = []time.Duration{0, 250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second}

// errNoSession is returned by SendTun while a reconnect is in flight.
var errNoSession = errors.New("mobile: no active session (reconnecting)")

// errConnectCancelled is returned by Connect when CancelConnect aborted it.
var errConnectCancelled = errors.New("mobile: connect cancelled")

// errPingNoSession is returned by Ping when no session is active.
var errPingNoSession = errors.New("no active session")

// connectCancels tracks the cancel functions of Connect calls in progress so
// CancelConnect can abort a dial that is still running (review M17).
var (
	connectCancelsMu sync.Mutex
	connectCancels   = map[uint64]context.CancelFunc{}
	connectCancelSeq uint64
)

func registerConnectCancel(cancel context.CancelFunc) uint64 {
	connectCancelsMu.Lock()
	connectCancelSeq++
	id := connectCancelSeq
	connectCancels[id] = cancel
	connectCancelsMu.Unlock()
	return id
}

func unregisterConnectCancel(id uint64) {
	connectCancelsMu.Lock()
	delete(connectCancels, id)
	connectCancelsMu.Unlock()
}

// CancelConnect aborts every Connect call that is still in progress (the
// Android "Disconnect" button, or a new connect replacing a slow dial). It is
// safe to call when nothing is connecting; an established session is not
// affected (use Session.Close for that).
func CancelConnect() {
	connectCancelsMu.Lock()
	cancels := make([]context.CancelFunc, 0, len(connectCancels))
	for _, c := range connectCancels {
		cancels = append(cancels, c)
	}
	connectCancelsMu.Unlock()
	for _, c := range cancels {
		c()
	}
}

// Session is one Android tunnel: a WebRTC Direct session to the server's
// upn://v2 endpoint, kept alive across network changes and session loss.
type Session struct {
	profile config.CanonicalProfile
	mtu     int
	cfg     Config

	transport *webrtc.Transport
	protectFn func(fd int) error
	// memory is the per-network endpoint memory (nil when MemoryPath is
	// empty or endpoint memory is disabled) and networkKey the bucket it
	// learns in for the active network.
	memory     *netmemory.Memory
	networkKey string

	ctx    context.Context
	cancel context.CancelFunc
	stop   chan struct{} // closed by Close
	redial chan struct{} // buffered(1): network changed
	done   chan struct{} // closed when the watcher goroutine exits

	mu             sync.Mutex
	sess           transportiface.Session
	localInterface *transportiface.LocalInterface
	resumeToken    string
	slot           int
	reconnects     uint64
	lastProbeRTTMs float64
	lastError      string
	closed         bool

	txDropped atomic.Uint64
	rxDropped atomic.Uint64
}

// Connect parses the stored profile JSON, opens the WebRTC Direct session,
// proves the data plane with a real in-tunnel probe and returns the live
// session. Progress is reported through Config.Events; the session keeps
// itself alive (reconnect with the resume token on a fresh credential slot)
// until Close.
func Connect(profileJSON string, cfgIn *Config) (*Session, error) {
	// gobind only binds pointer parameters for Go structs, so the Java bridge
	// passes a mobile.Config instance here. A nil pointer means "defaults".
	var cfg Config
	if cfgIn != nil {
		cfg = *cfgIn
	}
	var p config.CanonicalProfile
	if err := json.Unmarshal([]byte(profileJSON), &p); err != nil {
		return nil, fmt.Errorf("mobile: profile JSON: %w", err)
	}
	if !p.IsV2() || p.WebRTC == nil {
		return nil, config.ErrReimportV2
	}
	if err := config.ValidateProfile(&p); err != nil {
		return nil, err
	}
	mtu := int(p.MTU)
	if cfg.MTU > 0 {
		mtu = cfg.MTU
	}
	mtu = clampMTU(mtu)

	ctx, cancel := context.WithCancel(context.Background())
	cancelID := registerConnectCancel(cancel)
	defer unregisterConnectCancel(cancelID)
	s := &Session{
		profile: p,
		mtu:     mtu,
		cfg:     cfg,
		ctx:     ctx,
		cancel:  cancel,
		stop:    make(chan struct{}),
		redial:  make(chan struct{}, 1),
		done:    make(chan struct{}),
	}
	s.transport = &webrtc.Transport{Dial: webrtc.DialConfig{
		IncludeLoopback: cfg.includeLoopback,
		Timeouts:        s.timeouts(),
	}}
	if cfg.MemoryPath != "" && !netmemory.Disabled() {
		s.memory = netmemory.Open(cfg.MemoryPath)
	}
	if k := strings.TrimSpace(cfg.NetworkKey); k != "" {
		s.networkKey = k
	} else {
		s.networkKey = netmemory.MobileKey(cfg.InterfaceName, "", cfg.LocalIP)
	}
	if s.memory != nil {
		s.transport.Memory = s.memory
		s.transport.NetworkKey = s.networkKey
	}
	// The config's EndpointLock is authoritative on every connect: an empty
	// value (or "auto"/"none") clears a lock persisted by an earlier session,
	// so the user can always return to automatic endpoint ordering.
	if lock, err := netmemory.NormalizeLock(cfg.EndpointLock); err != nil {
		log.Printf("mobile: ignoring endpoint lock %q: %v", cfg.EndpointLock, err)
	} else {
		if s.memory != nil {
			_ = s.memory.SetLock(lock)
		}
		s.transport.EndpointLock = lock
	}
	// DTLS ClientHello mimicry: the profile from the user's Tunnel Defaults
	// (empty means "auto", a random captured Chrome or Firefox hello per
	// session). "off" sends pion's plain hello. An invalid value is ignored
	// and keeps "auto".
	if profile, err := clienthello.Normalize(cfg.ClientHelloProfile); err != nil {
		log.Printf("mobile: ignoring ClientHello profile %q: %v", cfg.ClientHelloProfile, err)
		s.transport.ClientHelloProfile = clienthello.Auto
	} else {
		s.transport.ClientHelloProfile = profile
	}
	s.transport.Dial.ClientHelloProfile = s.transport.ClientHelloProfile
	s.transport.Dial.DTLSMimicry = s.transport.ClientHelloProfile != clienthello.Off
	// Smart TUN: the same WebRTC TUN session, with the DTLS handshake reshaped
	// on the outer UDP socket (no raw socket, no root). An empty or "off"
	// setting keeps plain TUN; an invalid value is logged and the Android
	// defaults are used, so a corrupted setting never silently disables the
	// shaping the user chose.
	if raw := strings.TrimSpace(cfg.SmartTunConfig); raw != "" {
		sc, err := parseSmartTunConfig(raw)
		if err != nil {
			log.Printf("mobile: ignoring smart tun settings: %v; using defaults", err)
			sc = smarttun.DefaultConfigForGOOS(smartTunPlatform)
		}
		if sc.Strategy != smarttun.StrategyOff {
			s.transport.SmartTun = &sc
		}
	}
	if cfg.Protector != nil {
		protector := cfg.Protector
		s.protectFn = func(fd int) error {
			if !protector.Protect(fd) {
				return errors.New("VpnService.protect rejected the socket")
			}
			return nil
		}
	}
	s.setNetwork(cfg.LocalIP, cfg.InterfaceName, cfg.InterfaceIndex, cfg.InterfaceMTU)

	// A fresh connect starts on a random credential slot and walks the other
	// slots if the server never answers (same reasoning as the controller's
	// pickInitialSlot: a dead session from a crashed process still holds its
	// ufrag until ICE fails).
	netmemory.InvalidateNetworkCache()
	startSlot := randomSlot()
	var sess transportiface.Session
	var probe transportiface.ProbeResult
	var stage string
	var err error
	usedSlot := startSlot
	// excluded holds the endpoints whose in-tunnel probe failed during this
	// connect: the next endpoint of the profile is tried instead, and the
	// failure is recorded in the endpoint memory.
	excluded := map[string]bool{}
	maxAttempts := webrtc.CredentialSlots + len(p.WebRTC.Endpoints)
	for attempt := 0; attempt < maxAttempts; attempt++ {
		slot := (startSlot + attempt) % webrtc.CredentialSlots
		var dialed string
		sess, probe, dialed, stage, err = s.dial(ctx, "", slot, false, excluded)
		if err == nil {
			usedSlot = slot
			break
		}
		if stage == StageProbeFailed {
			// A strict endpoint lock never falls back to another endpoint:
			// excluding the locked endpoint would leave the lock matching
			// nothing and the next attempt would silently use automatic
			// ordering. Report the probe failure instead.
			if s.lockedEndpointIn(p) {
				break
			}
			if dialed != "" {
				excluded[dialed] = true
			}
			if len(excluded) >= len(p.WebRTC.Endpoints) {
				break
			}
			continue
		}
		// Only a failure before the session was authenticated can be a slot
		// collision; an auth rejection or a probe failure is a real failure.
		if stage != StageConnectFailed {
			break
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			err = errConnectCancelled
		}
		s.emit(StateError, stage, err.Error())
		cancel()
		close(s.done)
		return nil, err
	}

	info := sess.Info()
	s.mu.Lock()
	s.sess = sess
	s.resumeToken = info.ResumeToken
	s.slot = (usedSlot + 1) % webrtc.CredentialSlots
	s.lastProbeRTTMs = probe.RTTMs
	s.mu.Unlock()
	s.attachTunSink(sess)
	s.emit(StateDataPlaneOperational, transportiface.StageDataPlaneOperational, operationalDetail(info, probe.RTTMs, false))
	go s.watch()
	return s, nil
}

func (s *Session) timeouts() webrtc.Timeouts {
	if s.cfg.timeouts == nil {
		return webrtc.Timeouts{}
	}
	return webrtc.Timeouts{
		Keepalive:    time.Duration(s.cfg.timeouts.Keepalive) * time.Millisecond,
		Disconnected: time.Duration(s.cfg.timeouts.Disconnected) * time.Millisecond,
		Failed:       time.Duration(s.cfg.timeouts.Failed) * time.Millisecond,
	}
}

func (s *Session) probeTimeout() time.Duration {
	if s.cfg.probeTimeout > 0 {
		return time.Duration(s.cfg.probeTimeout) * time.Millisecond
	}
	return defaultProbeTimeout
}

func (s *Session) authTimeout() time.Duration {
	if s.cfg.authTimeoutMs > 0 {
		return time.Duration(s.cfg.authTimeoutMs) * time.Millisecond
	}
	return defaultAuthTimeout
}

func randomSlot() int {
	var b [1]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0
	}
	return int(b[0]) % webrtc.CredentialSlots
}

func operationalDetail(info transportiface.SessionInfo, rttMs float64, resumed bool) string {
	return fmt.Sprintf("vpn_ip=%s mtu=%d dns=%s endpoint=%s rtt_ms=%.2f resumed=%t",
		info.VPNIP, info.MTU, info.DNS, info.Endpoint, rttMs, resumed)
}

func (s *Session) emit(state, stage, detail string) {
	if s.cfg.Events == nil {
		return
	}
	s.cfg.Events.OnState(state, stage, detail)
}

// setNetwork records the physical interface the outer socket must use.
func (s *Session) setNetwork(localIP, name string, index, mtu int) {
	li := &transportiface.LocalInterface{
		Name:  strings.TrimSpace(name),
		Index: index,
		MTU:   mtu,
		IPv4:  strings.TrimSpace(localIP),
	}
	s.mu.Lock()
	if li.IPv4 == "" || li.Name == "" {
		s.localInterface = nil
	} else {
		s.localInterface = li
	}
	s.mu.Unlock()
}

func (s *Session) sessionConfig(resume string, slot int, onStage func(string), exclude map[string]bool) transportiface.SessionConfig {
	cfg := transportiface.SessionConfig{
		ClientID:    s.profile.ClientCredentials.ClientID,
		AuthToken:   s.profile.ClientCredentials.AuthToken,
		MTU:         s.mtu,
		ResumeToken: resume,
		Slot:        slot,
		AuthTimeout: s.authTimeout(),
		ProtectFD:   s.protectFn,
		OnStage:     onStage,
	}
	for _, ep := range s.profile.WebRTC.Endpoints {
		if exclude[net.JoinHostPort(ep.Address, strconv.Itoa(ep.Port))] {
			continue
		}
		cfg.Endpoints = append(cfg.Endpoints, transportiface.Endpoint{
			Address:     ep.Address,
			Port:        ep.Port,
			Fingerprint: ep.DTLSFingerprint,
		})
	}
	s.mu.Lock()
	cfg.LocalInterface = s.localInterface
	s.mu.Unlock()
	return cfg
}

// lockedEndpointIn reports whether a strict endpoint lock is active and
// matches one of the profile's endpoints (a lock that matches nothing is
// ignored by the transport and automatic ordering is used).
func (s *Session) lockedEndpointIn(p config.CanonicalProfile) bool {
	lock := strings.TrimSpace(s.transport.EndpointLock)
	if lock == "" && s.memory != nil {
		lock = s.memory.Lock()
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

// dial runs one transport connect plus the in-tunnel probe. It returns the
// stage that failed ("" on success): StageConnectFailed, StageAuthFailed or
// StageProbeFailed, and the endpoint that was dialed (for the probe-failure
// fallback and the endpoint memory). While reconnecting, stages are reported
// with the StateReconnecting state so the UI stays in "reconnecting".
func (s *Session) dial(ctx context.Context, resume string, slot int, reconnecting bool, exclude map[string]bool) (transportiface.Session, transportiface.ProbeResult, string, string, error) {
	onStage := func(stage string) {
		switch stage {
		case transportiface.StageEndpointReachable, transportiface.StageSessionEstablishing, transportiface.StageAuthenticated:
		default:
			// "tun_open" (and anything else the transport adds later) is
			// internal progress: the app only hears about the four plan
			// stages, and data_plane_operational comes after the probe.
			return
		}
		if reconnecting {
			s.emit(StateReconnecting, stage, "")
			return
		}
		s.emit(stage, stage, "")
	}
	cfg := s.sessionConfig(resume, slot, onStage, exclude)
	// Copy the transport and attach the current network key: the session's
	// active network can change (RedialOnNetwork) while the transport lives on.
	s.mu.Lock()
	tr := *s.transport
	tr.NetworkKey = s.networkKey
	s.mu.Unlock()
	sess, err := tr.Connect(ctx, cfg)
	if err != nil {
		stage := StageConnectFailed
		if errors.Is(err, webrtc.ErrAuthRejected) || strings.Contains(err.Error(), "auth rejected") {
			stage = StageAuthFailed
		}
		return nil, transportiface.ProbeResult{}, "", stage, err
	}
	probeCtx, cancel := context.WithTimeout(ctx, s.probeTimeout())
	defer cancel()
	res, err := sess.Probe(probeCtx)
	if err != nil {
		dialed := sess.Info().Endpoint
		_ = sess.Close()
		if s.memory != nil {
			s.memory.RecordFailure(tr.NetworkKey, dialed)
		}
		return nil, res, dialed, StageProbeFailed, fmt.Errorf("in-tunnel probe failed: %w", err)
	}
	return sess, res, "", "", nil
}

// attachTunSink routes tunnel -> TUN packets to the app. Only IPv4 packets
// within the tunnel MTU are delivered (the interface is IPv4 only).
func (s *Session) attachTunSink(sess transportiface.Session) {
	sink := s.cfg.TunSink
	if sink == nil {
		return
	}
	mtu := s.mtu
	sess.Tun().OnPacket(func(pkt []byte) {
		if !usableIPv4(pkt, mtu) {
			s.rxDropped.Add(1)
			return
		}
		sink.OnTunPacket(pkt)
	})
}

// watch waits for the current session to die (or for a network-change redial)
// and re-establishes it, resuming the same tunnel address with the resume
// token on the next credential slot.
func (s *Session) watch() {
	defer close(s.done)
	for {
		s.mu.Lock()
		cur := s.sess
		closed := s.closed
		s.mu.Unlock()
		if closed {
			return
		}
		var done <-chan struct{}
		if cur != nil {
			done = cur.Done()
		}
		select {
		case <-s.stop:
			return
		case <-s.redial:
			// Review L11: drop the current session before reconnecting so
			// SendTun does not keep feeding a socket that is being replaced
			// and Stats does not report the old session as connected.
			s.mu.Lock()
			old := s.sess
			s.sess = nil
			s.mu.Unlock()
			if old != nil {
				_ = old.Close()
			}
			s.reconnect("network changed")
		case <-done:
			// Review L11: the session is dead; clear it so SendTun returns
			// errNoSession and Stats reports connected=false while the
			// reconnect is in flight.
			s.mu.Lock()
			if s.sess == cur {
				s.sess = nil
			}
			s.mu.Unlock()
			s.reconnect("session lost")
		}
	}
}

func (s *Session) isClosed() bool {
	select {
	case <-s.stop:
		return true
	default:
		return false
	}
}

func (s *Session) reconnect(reason string) {
	s.emit(StateReconnecting, transportiface.StageReconnecting, reason)
	for attempt := 0; ; attempt++ {
		if s.isClosed() {
			return
		}
		delay := reconnectBackoff[min(attempt, len(reconnectBackoff)-1)]
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-s.stop:
				timer.Stop()
				return
			case <-s.redial:
				// New network information arrived: try again right away.
				timer.Stop()
				attempt = -1
				continue
			case <-timer.C:
			}
		}
		if s.isClosed() {
			return
		}
		s.mu.Lock()
		resume := s.resumeToken
		slot := s.slot
		s.mu.Unlock()

		sess, probe, _, stage, err := s.dial(s.ctx, resume, slot, true, nil)
		if err != nil {
			if s.isClosed() {
				return
			}
			s.mu.Lock()
			s.lastError = err.Error()
			s.mu.Unlock()
			s.emit(StateReconnecting, stage, err.Error())
			continue
		}
		info := sess.Info()
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = sess.Close()
			return
		}
		s.sess = sess
		s.reconnects++
		if info.ResumeToken != "" {
			s.resumeToken = info.ResumeToken
		}
		s.slot = (slot + 1) % webrtc.CredentialSlots
		s.lastProbeRTTMs = probe.RTTMs
		s.lastError = ""
		s.mu.Unlock()
		s.attachTunSink(sess)
		s.emit(StateDataPlaneOperational, transportiface.StageDataPlaneOperational, operationalDetail(info, probe.RTTMs, true))
		return
	}
}

// Redial tells the session that the device's active network changed: the
// outer socket must be rebound to the new local address and interface and the
// session resumed with the same tunnel address. It returns immediately;
// progress is reported through Events (reconnecting -> ... ->
// data_plane_operational). An empty localIP clears the pinning (the OS picks
// the address).
func (s *Session) Redial(localIP string, interfaceName string, interfaceIndex int, interfaceMTU int) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("mobile: session closed")
	}
	s.mu.Unlock()
	s.setNetwork(localIP, interfaceName, interfaceIndex, interfaceMTU)
	select {
	case s.redial <- struct{}{}:
	default:
	}
	return nil
}

// RedialOnNetwork is Redial plus the new network key: when the device moves to
// another network (new Wi-Fi, mobile data) the endpoint memory switches to
// that network's bucket, so the endpoints that worked there are tried first.
// An empty networkKey keeps the current bucket.
func (s *Session) RedialOnNetwork(localIP string, interfaceName string, interfaceIndex int, interfaceMTU int, networkKey string) error {
	if k := strings.TrimSpace(networkKey); k != "" {
		s.mu.Lock()
		s.networkKey = k
		s.mu.Unlock()
	}
	return s.Redial(localIP, interfaceName, interfaceIndex, interfaceMTU)
}

// SendTun sends one IPv4 packet from the TUN device to the server over the
// unreliable, unordered tun channel. Non-IPv4 packets and packets larger than
// the tunnel MTU are dropped (counted in Stats as tun_tx_dropped); a full send
// buffer drops the packet too (the inner protocol recovers it) and is not an
// error for the caller.
func (s *Session) SendTun(packet []byte) error {
	s.mu.Lock()
	cur := s.sess
	mtu := s.mtu
	s.mu.Unlock()
	if cur == nil {
		return errNoSession
	}
	if !usableIPv4(packet, mtu) {
		s.txDropped.Add(1)
		return nil
	}
	if err := cur.Tun().Send(packet); err != nil && !errors.Is(err, webrtc.ErrBackpressure) {
		return err
	}
	return nil
}

// Info returns the session identity as JSON:
// {"session_id","endpoint","vpn_ip","mtu","dns","gateway"}.
func (s *Session) Info() string {
	s.mu.Lock()
	cur := s.sess
	s.mu.Unlock()
	if cur == nil {
		return "{}"
	}
	b, err := json.Marshal(cur.Info())
	if err != nil {
		return "{}"
	}
	return string(b)
}

// statsPayload is the JSON returned by Stats.
type statsPayload struct {
	Connected      bool                  `json:"connected"`
	VPNIP          string                `json:"vpn_ip,omitempty"`
	MTU            int                   `json:"mtu,omitempty"`
	Reconnects     uint64                `json:"reconnects"`
	LastProbeRTTMs float64               `json:"last_probe_rtt_ms,omitempty"`
	LastError      string                `json:"last_error,omitempty"`
	TxDropped      uint64                `json:"ipv4_tx_dropped,omitempty"`
	RxDropped      uint64                `json:"ipv4_rx_dropped,omitempty"`
	Session        *transportiface.Stats `json:"session,omitempty"`
	// EndpointMemory is the learned endpoint state of the active network.
	EndpointMemory *netmemory.Summary `json:"endpoint_memory,omitempty"`
}

// Stats returns the session counters as JSON (the same field names as the
// desktop core's get_stats session block).
func (s *Session) Stats() string {
	s.mu.Lock()
	cur := s.sess
	reconnects := s.reconnects
	lastProbe := s.lastProbeRTTMs
	lastErr := s.lastError
	networkKey := s.networkKey
	mem := s.memory
	s.mu.Unlock()
	out := statsPayload{
		Connected:      cur != nil,
		MTU:            s.mtu,
		Reconnects:     reconnects,
		LastProbeRTTMs: lastProbe,
		LastError:      lastErr,
		TxDropped:      s.txDropped.Load(),
		RxDropped:      s.rxDropped.Load(),
	}
	if cur != nil {
		st := cur.Stats()
		out.Session = &st
		out.VPNIP = st.VPNIP
	}
	if mem != nil {
		if sum := mem.Summary(networkKey); len(sum.Candidates) > 0 || sum.Lock != "" || sum.LastWinner != "" {
			out.EndpointMemory = &sum
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// Ping measures a real round trip to the VPN server on the active session: a
// ctrl-channel ping/pong (app-level keepalive), the same probe the desktop
// core's Ping uses. timeoutMs bounds the wait: zero or negative selects the
// 4 s default and values above 10 s are capped at 10 s. It returns the
// round-trip time in milliseconds (rounded, at least 1) and an error when
// there is no active session ("no active session") or the server does not
// answer in time ("ping timed out").
func (s *Session) Ping(timeoutMs int) (int64, error) {
	s.mu.Lock()
	cur := s.sess
	s.mu.Unlock()
	if cur == nil {
		return 0, errPingNoSession
	}
	timeout := defaultPingTimeout
	if timeoutMs > 0 {
		timeout = time.Duration(timeoutMs) * time.Millisecond
		if timeoutMs > int(maxPingTimeout/time.Millisecond) || timeout > maxPingTimeout {
			timeout = maxPingTimeout
		}
	}
	parent := s.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	rtt, err := cur.Ping(ctx)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return 0, errors.New("ping timed out")
		}
		return 0, err
	}
	ms := int64((rtt + time.Millisecond/2) / time.Millisecond)
	if ms < 1 {
		ms = 1
	}
	return ms, nil
}

// Resolve sends a DNS query over the tunnel's dns channel and returns the
// answer addresses as a JSON array of strings (gobind cannot bind []string).
// qtype is 1 (A) or 28 (AAAA); the Android interface is IPv4 only, so callers
// normally ask for A.
func (s *Session) Resolve(name string, qtype int) (string, error) {
	ips, err := s.resolve(name, qtype)
	if err != nil {
		return "", err
	}
	if ips == nil {
		ips = []string{}
	}
	b, err := json.Marshal(ips)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// resolve is the Go form of Resolve: the answer addresses as strings.
func (s *Session) resolve(name string, qtype int) ([]string, error) {
	s.mu.Lock()
	cur := s.sess
	s.mu.Unlock()
	if cur == nil {
		return nil, errNoSession
	}
	ctx, cancel := context.WithTimeout(s.ctx, resolveTimeout)
	defer cancel()
	ips, err := cur.Resolve(ctx, name, uint16(qtype))
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out, nil
}

// Stream is one reliable, ordered stream to a target ("host:port") through the
// tunnel (the s-N data channels). It behaves like a TCP connection:
// CloseWrite half-closes the write side, Reset aborts both directions.
type Stream struct {
	st transportiface.Stream
}

// Read reads from the stream.
func (s *Stream) Read(b []byte) (int, error) { return s.st.Read(b) }

// Write writes to the stream.
func (s *Stream) Write(b []byte) (int, error) { return s.st.Write(b) }

// Close closes the stream.
func (s *Stream) Close() error { return s.st.Close() }

// CloseWrite half-closes the write side.
func (s *Stream) CloseWrite() error { return s.st.CloseWrite() }

// Reset aborts both directions.
func (s *Stream) Reset() error { return s.st.Reset() }

// OpenStream opens a reliable, ordered stream to target ("host:port") through
// the tunnel.
func (s *Session) OpenStream(target string) (*Stream, error) {
	s.mu.Lock()
	cur := s.sess
	s.mu.Unlock()
	if cur == nil {
		return nil, errNoSession
	}
	ctx, cancel := context.WithTimeout(s.ctx, streamOpenTimeout)
	defer cancel()
	st, err := cur.OpenStream(ctx, target)
	if err != nil {
		return nil, err
	}
	return &Stream{st: st}, nil
}

// Close tears the session down and stops reconnecting.
func (s *Session) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	cur := s.sess
	s.sess = nil
	s.mu.Unlock()
	close(s.stop)
	s.cancel()
	if cur != nil {
		_ = cur.Close()
	}
	<-s.done
	s.emit(StateDisconnected, transportiface.StageDisconnected, "closed")
	return nil
}
