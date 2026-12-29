package webrtc

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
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

	// Hooks (all optional), called from the listener's goroutines.
	OnAuth       func(*ServerSession)
	OnTun        func(*ServerSession)
	OnTunMessage func(*ServerSession, []byte)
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

	unknown atomic.Uint64
	dropped atomic.Uint64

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
	l.mu.Lock()
	_, exists := l.sessions[srvUfrag]
	_, busy := l.creating[srvUfrag]
	if exists || busy {
		l.mu.Unlock()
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
	pc.OnConnectionStateChange(func(state pion.PeerConnectionState) {
		if state == pion.PeerConnectionStateFailed || state == pion.PeerConnectionStateClosed {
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
	}
	l.mu.Unlock()
}

// Close closes all sessions, the mux and the UDP socket.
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
		if mux := l.mux.Load(); mux != nil {
			_ = mux.Close()
		}
		_ = l.conn.Close()
	})
	l.wg.Wait()
	return nil
}

// ServerSession is one server-side PeerConnection, keyed by its derived
// server ufrag. It is unauthenticated until AUTH on ctrl succeeds; nothing is
// exposed to the data plane before that.
type ServerSession struct {
	id       string
	clientID string
	ufrag    string
	creds    Creds
	key      []byte
	pc       *pion.PeerConnection
	listener *Listener

	mu        sync.Mutex
	ctrl      *pion.DataChannel
	tun       *pion.DataChannel
	tunOrder  bool
	tunMaxRet *uint16
	echoBytes uint64
	echoHash  hash.Hash

	authed    atomic.Bool
	authTimer *time.Timer
	closed    atomic.Bool
	created   time.Time
}

// ID returns the session id.
func (s *ServerSession) ID() string { return s.id }

// ClientID returns the client the ufrag resolved to.
func (s *ServerSession) ClientID() string { return s.clientID }

// PC returns the underlying PeerConnection (tests and M2 integration).
func (s *ServerSession) PC() *pion.PeerConnection { return s.pc }

// Authed reports whether AUTH succeeded.
func (s *ServerSession) Authed() bool { return s.authed.Load() }

// Ctrl returns the ctrl channel once it exists.
func (s *ServerSession) Ctrl() *pion.DataChannel {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ctrl
}

// Tun returns the tun channel once it exists.
func (s *ServerSession) Tun() *pion.DataChannel {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tun
}

// TunReliability reports the reliability parameters the server observed on
// the in-band tun channel (from DCEP).
func (s *ServerSession) TunReliability() (ordered bool, maxRetransmits *uint16, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tun == nil {
		return false, nil, false
	}
	return s.tunOrder, s.tunMaxRet, true
}

// SendTun sends one packet on the tun channel, dropping it when the buffer is
// above the high-water mark or when the session is not authenticated.
func (s *ServerSession) SendTun(p []byte) error {
	if !s.authed.Load() {
		return ErrNotAuthenticated
	}
	s.mu.Lock()
	dc := s.tun
	s.mu.Unlock()
	if dc == nil {
		return errors.New("webrtc: tun channel not open")
	}
	if dc.BufferedAmount() > tunHighWater {
		return ErrBackpressure
	}
	return dc.Send(p)
}

// SendCtrl sends a JSON control message.
func (s *ServerSession) SendCtrl(v any) error {
	s.mu.Lock()
	dc := s.ctrl
	s.mu.Unlock()
	if dc == nil {
		return errors.New("webrtc: ctrl channel not open")
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return dc.SendText(string(b))
}

func (s *ServerSession) onDataChannel(dc *pion.DataChannel) {
	switch dc.Label() {
	case "ctrl":
		s.mu.Lock()
		s.ctrl = dc
		s.mu.Unlock()
		dc.OnMessage(s.onCtrlMessage)
	case "tun":
		ordered := dc.Ordered()
		maxRet := dc.MaxRetransmits()
		s.mu.Lock()
		s.tun = dc
		s.tunOrder = ordered
		s.tunMaxRet = maxRet
		s.mu.Unlock()
		dc.OnMessage(func(m pion.DataChannelMessage) {
			if s.listener.cfg.OnTunMessage != nil {
				s.listener.cfg.OnTunMessage(s, m.Data)
			}
		})
		if s.listener.cfg.OnTun != nil {
			s.listener.cfg.OnTun(s)
		}
	default:
		// Unknown in-band channel: ignored in the spike.
	}
}

// onCtrlMessage handles JSON control messages and the spike's binary echo
// (used only by the soak test).
func (s *ServerSession) onCtrlMessage(m pion.DataChannelMessage) {
	if !m.IsString {
		s.onCtrlBinary(m.Data)
		return
	}
	var head struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(m.Data, &head); err != nil {
		return
	}
	switch head.Type {
	case "auth":
		s.handleAuth(m.Data)
	case "ping":
		_ = s.SendCtrl(map[string]any{"type": "pong", "ts": nowUnix()})
	}
}

// onCtrlBinary implements a byte-counting echo for the soak test:
// [0x02][payload...] -> [0x03][uint64 total bytes][32-byte sha256 of all payload].
func (s *ServerSession) onCtrlBinary(data []byte) {
	if len(data) < 1 || data[0] != ctrlBinaryEchoReq {
		return
	}
	s.mu.Lock()
	s.echoBytes += uint64(len(data) - 1)
	_, _ = s.echoHash.Write(data[1:])
	total := s.echoBytes
	sum := s.echoHash.Sum(nil)
	s.mu.Unlock()
	ack := make([]byte, 1+8+32)
	ack[0] = ctrlBinaryEchoAck
	binary.BigEndian.PutUint64(ack[1:9], total)
	copy(ack[9:], sum)
	s.mu.Lock()
	ctrl := s.ctrl
	s.mu.Unlock()
	if ctrl != nil {
		_ = ctrl.Send(ack)
	}
}

func (s *ServerSession) handleAuth(data []byte) {
	var req AuthRequest
	if err := json.Unmarshal(data, &req); err != nil {
		s.reject("bad_auth", "malformed auth message")
		return
	}
	if s.authed.Load() {
		s.reject("bad_auth", "duplicate auth")
		return
	}
	if req.ClientID != s.clientID {
		s.reject("client_mismatch", "auth client does not match ufrag")
		return
	}
	if s.listener.cfg.Registry.Revoked(req.ClientID) {
		s.reject("revoked", "client is revoked")
		return
	}
	var remoteCert []byte
	if tr := s.pc.SCTP(); tr != nil && tr.Transport() != nil {
		remoteCert = tr.Transport().GetRemoteCertificate()
	}
	if len(remoteCert) == 0 {
		s.reject("no_dtls", "no remote DTLS certificate")
		return
	}
	actualCliFP := Fingerprint(remoteCert)
	if err := VerifyAuth(s.key, &req, actualCliFP, s.listener.identity.Fingerprint, time.Now()); err != nil {
		s.reject("auth_failed", err.Error())
		return
	}
	s.authed.Store(true)
	s.stopAuthTimer()
	_ = s.SendCtrl(map[string]any{
		"type":       "auth_ok",
		"session_id": s.id,
		"vpn_ip":     "10.88.0.2",
		"mtu":        s.listener.cfg.MTU,
		"dns":        "10.88.0.1",
	})
	if s.listener.cfg.OnAuth != nil {
		s.listener.cfg.OnAuth(s)
	}
}

// reject sends an auth_err and closes the session shortly after, so the
// message has a chance to leave the SCTP queue.
func (s *ServerSession) reject(code, msg string) {
	_ = s.SendCtrl(map[string]any{"type": "auth_err", "code": code, "message": msg})
	s.stopAuthTimer()
	go func() {
		time.Sleep(150 * time.Millisecond)
		s.Close()
	}()
}

// Close closes the PeerConnection and removes the session from the listener.
func (s *ServerSession) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	s.stopAuthTimer()
	s.listener.removeSession(s)
	return s.pc.Close()
}

// armAuthTimer starts the AUTH deadline. The timer pointer is guarded by s.mu
// because handleAuth, reject and Close run on pion goroutines and can race
// with the session's creation.
func (s *ServerSession) armAuthTimer(d time.Duration) {
	t := time.AfterFunc(d, func() {
		if !s.authed.Load() {
			s.reject("auth_timeout", "no AUTH within the allowed time")
		}
	})
	s.mu.Lock()
	s.authTimer = t
	s.mu.Unlock()
}

// stopAuthTimer stops the AUTH deadline if it is armed. It is safe to call
// from the timer callback itself and from multiple goroutines.
func (s *ServerSession) stopAuthTimer() {
	s.mu.Lock()
	t := s.authTimer
	s.authTimer = nil
	s.mu.Unlock()
	if t != nil {
		t.Stop()
	}
}

func randomID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
