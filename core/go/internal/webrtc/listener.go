package webrtc

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/stun/v4"
	pion "github.com/pion/webrtc/v4"
)

// ErrBackpressure is returned by SendTun when the data channel's send buffer
// is above its high-water mark; the caller drops the packet (it is IP
// traffic, the inner protocol recovers it).
var ErrBackpressure = errors.New("webrtc: tun channel send buffer above high water mark")

// ErrNotAuthenticated is returned by SendTun before AUTH succeeded.
var ErrNotAuthenticated = errors.New("webrtc: session not authenticated")

const (
	// tunHighWater is the BufferedAmount threshold above which tun packets are
	// dropped instead of queued.
	tunHighWater = 256 << 10

	ctrlBinaryEchoReq = 0x02
	ctrlBinaryEchoAck = 0x03

	// defaultResumeGrace is how long a closed session's lease stays reserved
	// for a client that reconnects with its session token.
	defaultResumeGrace = 30 * time.Second
)

// ListenerConfig configures the server side.
type ListenerConfig struct {
	Addr            string // UDP4 listen address; default "0.0.0.0:3478"
	Registry        *Registry
	Identity        *Identity // optional; generated when nil
	MTU             int
	Timeouts        Timeouts
	IncludeLoopback bool
	InterfaceFilter func(string) bool
	AuthTimeout     time.Duration // default 10 s

	// DataPlane receives the client's tun packets and delivers the server's
	// tun packets back. Nil means "spike mode": the session advertises a fixed
	// 10.88.0.2 lease and nothing is forwarded.
	DataPlane DataPlane
	// Streams dials s-N stream targets. Nil rejects stream opens.
	Streams StreamOpener
	// Resolver answers dns channel queries. Nil answers with an error.
	Resolver Resolver
	// ResumeGrace is how long a closed session's lease stays reserved for a
	// resume token. 0 means the default (30 s); negative releases immediately.
	ResumeGrace time.Duration
	// AllowSession is consulted for every new STUN session (per source IP in
	// upnd: the existing auth limiter). Nil allows all.
	AllowSession func(netip.AddrPort) bool
	// MaxSessions caps concurrently live sessions (0 = no cap).
	MaxSessions int

	// Hooks (all optional), called from the listener's goroutines.
	OnAuth       func(*ServerSession)
	OnTun        func(*ServerSession)
	OnTunMessage func(*ServerSession, []byte)
}

// tokenEntry is a resume token: the lease it protects, the client it belongs
// to and the session currently holding it (nil while in the resume grace).
type tokenEntry struct {
	clientID string
	lease    [4]byte
	owner    *ServerSession
	timer    *time.Timer
}

// Listener is the server's single UDP socket plus the ufrag demux. It creates
// a PeerConnection on the first STUN request that carries a valid derived
// credential (see docs/WEBRTC_IMPLEMENTATION_PLAN.md §3.4).
type Listener struct {
	cfg      ListenerConfig
	conn     *net.UDPConn
	mux      atomic.Pointer[ice.UDPMuxDefault]
	identity *Identity

	mu       sync.Mutex
	sessions map[string]*ServerSession // by server ufrag
	creating map[string]struct{}
	tokens   map[[16]byte]*tokenEntry
	rejects  map[string]uint64

	unknown             atomic.Uint64
	dropped             atomic.Uint64
	sessionsCreated     atomic.Uint64
	sessionsClosed      atomic.Uint64
	authOK              atomic.Uint64
	rateLimited         atomic.Uint64
	maxSessionsRejected atomic.Uint64
	createFailed        atomic.Uint64
	resumeHits          atomic.Uint64
	resumeMisses        atomic.Uint64
	resumeExpired       atomic.Uint64

	closeOnce sync.Once
	closed    chan struct{}
	wg        sync.WaitGroup
}

// Listen binds the UDP socket and starts the ufrag demux.
func Listen(cfg ListenerConfig) (*Listener, error) {
	if cfg.Registry == nil {
		return nil, errors.New("webrtc: listener needs a registry")
	}
	if cfg.Addr == "" {
		cfg.Addr = "0.0.0.0:3478"
	}
	if cfg.AuthTimeout <= 0 {
		cfg.AuthTimeout = 10 * time.Second
	}
	uaddr, err := net.ResolveUDPAddr("udp4", cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("webrtc: resolve listen addr: %w", err)
	}
	conn, err := net.ListenUDP("udp4", uaddr)
	if err != nil {
		return nil, fmt.Errorf("webrtc: listen udp: %w", err)
	}
	// A tun burst is thousands of 1 KiB datagrams back to back; the kernel
	// default UDP receive buffer (~208 KiB, a few ms of that burst) overflows
	// and silently drops datagrams while the mux read loop is descheduled.
	// The kernel caps the request at net.core.rmem_max, so a failure here is
	// not fatal.
	_ = conn.SetReadBuffer(socketReadBuffer)
	_ = conn.SetWriteBuffer(socketWriteBuffer)
	ident := cfg.Identity
	if ident == nil {
		ident, err = NewIdentity("upn-webrtc-server")
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	l := &Listener{
		cfg:      cfg,
		conn:     conn,
		identity: ident,
		sessions: make(map[string]*ServerSession),
		creating: make(map[string]struct{}),
		tokens:   make(map[[16]byte]*tokenEntry),
		rejects:  make(map[string]uint64),
		closed:   make(chan struct{}),
	}
	// NewUDPMuxDefault starts reading the socket immediately, so a packet can
	// reach onUnhandledPacket before Listen returns. The pointer is stored
	// atomically and every reader loads it; a packet that arrives before the
	// store is dropped and the client's STUN retransmission covers it.
	mux := ice.NewUDPMuxDefault(ice.UDPMuxParams{
		UDPConn:           conn,
		OnUnhandledPacket: l.onUnhandledPacket,
	})
	l.mux.Store(mux)
	return l, nil
}

// Addr returns the bound UDP address.
func (l *Listener) Addr() *net.UDPAddr { return l.conn.LocalAddr().(*net.UDPAddr) }

// Endpoint returns the endpoint a client would put in its profile.
func (l *Listener) Endpoint() Endpoint {
	a := l.Addr()
	return Endpoint{Addr: a.IP.String(), Port: a.Port, Fingerprint: l.identity.Fingerprint}
}

// Identity returns the listener's DTLS identity.
func (l *Listener) Identity() *Identity { return l.identity }

// UnknownUfrags returns how many STUN packets arrived for an unknown or
// expired ufrag.
func (l *Listener) UnknownUfrags() uint64 { return l.unknown.Load() }

// Counters returns a snapshot of the listener's session-level counters.
func (l *Listener) Counters() ListenerCounters {
	l.mu.Lock()
	rej := make(map[string]uint64, len(l.rejects))
	for k, v := range l.rejects {
		rej[k] = v
	}
	l.mu.Unlock()
	return ListenerCounters{
		SessionsCreated: l.sessionsCreated.Load(),
		SessionsClosed:  l.sessionsClosed.Load(),
		AuthOK:          l.authOK.Load(),
		AuthFailed:      rej["auth_failed"],
		RejectedByCode:  rej,
		UnknownUfrag:    l.unknown.Load(),
		RateLimited:     l.rateLimited.Load(),
		MaxSessions:     l.maxSessionsRejected.Load(),
		CreateFailed:    l.createFailed.Load(),
		ResumeHits:      l.resumeHits.Load(),
		ResumeMisses:    l.resumeMisses.Load(),
		ResumeExpired:   l.resumeExpired.Load(),
	}
}

func (l *Listener) countReject(code string) {
	l.mu.Lock()
	l.rejects[code]++
	l.mu.Unlock()
}

// onUnhandledPacket is called synchronously by the UDPMux read loop for every
// packet that cannot be routed to an existing muxed connection. It must not
// block and the slice is reused, so the work is handed to a goroutine with a
// copy. The triggering packet is dropped; the client's STUN retransmission is
// dispatched normally once the session has registered its ufrag with the mux.
func (l *Listener) onUnhandledPacket(data []byte, from netip.AddrPort) {
	if l.mux.Load() == nil || !stun.IsMessage(data) {
		return
	}
	msg := &stun.Message{Raw: append([]byte(nil), data...)}
	if err := msg.Decode(); err != nil {
		return
	}
	attr, err := msg.Get(stun.AttrUsername)
	if err != nil {
		return
	}
	srvUfrag, cliUfrag, err := ParseUsername(string(attr))
	if err != nil {
		return
	}
	e, ok := l.cfg.Registry.Lookup(srvUfrag)
	if !ok || e.creds.ClientUfrag != cliUfrag {
		l.unknown.Add(1)
		return
	}
	if l.cfg.AllowSession != nil && !l.cfg.AllowSession(from) {
		l.rateLimited.Add(1)
		return
	}
	l.mu.Lock()
	_, exists := l.sessions[srvUfrag]
	_, busy := l.creating[srvUfrag]
	if exists || busy {
		l.mu.Unlock()
		return
	}
	if l.cfg.MaxSessions > 0 && len(l.sessions)+len(l.creating) >= l.cfg.MaxSessions {
		l.mu.Unlock()
		l.maxSessionsRejected.Add(1)
		return
	}
	l.creating[srvUfrag] = struct{}{}
	l.mu.Unlock()

	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		defer func() {
			l.mu.Lock()
			delete(l.creating, srvUfrag)
			l.mu.Unlock()
		}()
		if err := l.createSession(e); err != nil {
			l.dropped.Add(1)
			l.createFailed.Add(1)
		}
	}()
}

// createSession builds the server PeerConnection for one validated ufrag.
func (l *Listener) createSession(e entry) error {
	select {
	case <-l.closed:
		return errors.New("webrtc: listener closed")
	default:
	}
	mux := l.mux.Load()
	if mux == nil {
		return errors.New("webrtc: listener mux not ready")
	}
	se := newSettingEngine(e.creds.ServerUfrag, e.creds.ServerPwd, EngineConfig{
		MTU:             l.cfg.MTU,
		Timeouts:        l.cfg.Timeouts,
		IncludeLoopback: l.cfg.IncludeLoopback,
		InterfaceFilter: l.cfg.InterfaceFilter,
		UDPMux:          mux,
	}, true)
	api := pion.NewAPI(pion.WithSettingEngine(se))
	pc, err := api.NewPeerConnection(pion.Configuration{
		Certificates: []pion.Certificate{*l.identity.Cert},
	})
	if err != nil {
		return fmt.Errorf("webrtc: server peer connection: %w", err)
	}
	s := &ServerSession{
		id:       randomID(),
		clientID: e.creds.ClientID,
		ufrag:    e.creds.ServerUfrag,
		creds:    e.creds,
		key:      e.key,
		pc:       pc,
		listener: l,
		created:  time.Now(),
		echoHash: sha256.New(),
	}
	pc.OnDataChannel(s.onDataChannel)
	// Disconnected counts as dead on the server as well as on the client
	// (client.go): after the ICE disconnect timeout the session can neither
	// send nor receive, so closing it at once (a) frees the lease into the
	// resume grace one failed-timeout earlier and (b) removes the session's
	// address mapping from the listener mux, so a client that redials from
	// the same source address (same NAT mapping or a re-used port) reaches
	// onUnhandledPacket and gets a new session instead of being dispatched to
	// the dead one. Measured in M6: without this, a redial from the same
	// address inside the 25-30 s window failed with "ctrl channel did not
	// open in time".
	pc.OnConnectionStateChange(func(state pion.PeerConnectionState) {
		switch state {
		case pion.PeerConnectionStateDisconnected, pion.PeerConnectionStateFailed, pion.PeerConnectionStateClosed:
			s.Close()
		}
	})

	offer := pion.SessionDescription{Type: pion.SDPTypeOffer, SDP: SynthesizeClientDescription(e.creds.ClientUfrag, e.creds.ClientPwd)}
	if err := pc.SetRemoteDescription(offer); err != nil {
		_ = pc.Close()
		return fmt.Errorf("webrtc: server set remote description: %w", err)
	}
	answer, err := pc.CreateAnswer(nil)
	if err != nil {
		_ = pc.Close()
		return fmt.Errorf("webrtc: server create answer: %w", err)
	}
	if err := pc.SetLocalDescription(answer); err != nil {
		_ = pc.Close()
		return fmt.Errorf("webrtc: server set local description: %w", err)
	}

	// Arm the AUTH deadline before the session becomes visible: handleAuth,
	// reject and Close can then only ever see a fully initialised timer.
	s.armAuthTimer(l.cfg.AuthTimeout)

	l.mu.Lock()
	select {
	case <-l.closed:
		l.mu.Unlock()
		_ = pc.Close()
		return errors.New("webrtc: listener closed")
	default:
	}
	l.sessions[e.creds.ServerUfrag] = s
	l.sessionsCreated.Add(1)
	l.mu.Unlock()
	return nil
}

// Sessions returns a snapshot of the current sessions.
func (l *Listener) Sessions() []*ServerSession {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]*ServerSession, 0, len(l.sessions))
	for _, s := range l.sessions {
		out = append(out, s)
	}
	return out
}

func (l *Listener) removeSession(s *ServerSession) {
	l.mu.Lock()
	if cur, ok := l.sessions[s.ufrag]; ok && cur == s {
		delete(l.sessions, s.ufrag)
		l.sessionsClosed.Add(1)
	}
	l.mu.Unlock()
}

func (l *Listener) resumeGrace() time.Duration {
	switch {
	case l.cfg.ResumeGrace < 0:
		return 0
	case l.cfg.ResumeGrace == 0:
		return defaultResumeGrace
	default:
		return l.cfg.ResumeGrace
	}
}

// registerToken records the lease behind a resume token for a live session.
func (l *Listener) registerToken(tok [16]byte, s *ServerSession) {
	l.mu.Lock()
	l.tokens[tok] = &tokenEntry{clientID: s.clientID, lease: s.lease, owner: s}
	l.mu.Unlock()
}

// claimToken moves the lease behind tok to s when the token is live or in its
// grace period and belongs to the same client. A live previous session is
// handed over (detached and closed) without releasing the lease.
func (l *Listener) claimToken(tok [16]byte, s *ServerSession) ([16]byte, bool) {
	l.mu.Lock()
	e, ok := l.tokens[tok]
	if !ok || e.clientID != s.clientID {
		l.mu.Unlock()
		// A token that cannot be honoured is a miss: the caller allocates a
		// fresh lease instead of taking one over.
		l.resumeMisses.Add(1)
		log.Printf("upn webrtc: resume token miss for client %s (unknown, expired or another client's); allocating a new lease", s.clientID)
		return [16]byte{}, false
	}
	// Rotate the token on every claim: the token that travelled on the old
	// connection is spent, and the new session gets a fresh one for the same
	// lease.
	newTok := randomToken()
	delete(l.tokens, tok)
	l.tokens[newTok] = e
	old := e.owner
	e.owner = s
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	lease := e.lease
	l.resumeHits.Add(1)
	l.mu.Unlock()
	s.lease = lease
	s.hasLease = true
	if old != nil && old != s {
		old.handOver()
	}
	return newTok, true
}

// releaseTokenLater leaves the lease of a closing session reserved for the
// resume grace, then releases it through the data plane.
func (l *Listener) releaseTokenLater(tok [16]byte, s *ServerSession, grace time.Duration) {
	l.mu.Lock()
	e, ok := l.tokens[tok]
	if !ok || e.owner != s {
		l.mu.Unlock()
		return
	}
	e.owner = nil
	if grace <= 0 {
		delete(l.tokens, tok)
		lease := e.lease
		l.mu.Unlock()
		l.releaseLease(lease)
		return
	}
	e.timer = time.AfterFunc(grace, func() { l.expireToken(tok) })
	l.mu.Unlock()
}

func (l *Listener) expireToken(tok [16]byte) {
	l.mu.Lock()
	e, ok := l.tokens[tok]
	if !ok || e.owner != nil {
		l.mu.Unlock()
		return
	}
	delete(l.tokens, tok)
	lease := e.lease
	l.mu.Unlock()
	l.resumeExpired.Add(1)
	log.Printf("upn webrtc: resume grace expired for client %s lease %s; releasing it", e.clientID, FormatIPv4(lease))
	l.releaseLease(lease)
}

func (l *Listener) releaseLease(lease [4]byte) {
	if dp := l.cfg.DataPlane; dp != nil {
		dp.Release(lease)
	}
}

// Close closes all sessions, the mux and the UDP socket, and releases every
// lease this listener still holds a token for.
func (l *Listener) Close() error {
	l.closeOnce.Do(func() {
		close(l.closed)
		l.mu.Lock()
		list := make([]*ServerSession, 0, len(l.sessions))
		for _, s := range l.sessions {
			list = append(list, s)
		}
		l.mu.Unlock()
		for _, s := range list {
			s.Close()
		}
		l.mu.Lock()
		for tok, e := range l.tokens {
			if e.timer != nil {
				e.timer.Stop()
			}
			delete(l.tokens, tok)
			l.releaseLease(e.lease)
		}
		l.mu.Unlock()
		if mux := l.mux.Load(); mux != nil {
			_ = mux.Close()
		}
		_ = l.conn.Close()
	})
	l.wg.Wait()
	return nil
}
