package webrtc

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"sync"
	"sync/atomic"
	"time"

	pion "github.com/pion/webrtc/v4"
)

// DataPlane is the server's raw IPv4 sink behind the tun channel. It is
// satisfied structurally by *servervpn.RawServer, so this package never
// imports servervpn and stays testable (and buildable) off Linux:
//
//	Reserve                  allocate a client address
//	Release                  free it
//	AttachClientKeepLease    attach a deliver callback; the returned detach
//	                         removes the client but leaves the address
//	                         reserved so a resumed session can take it over
//	InjectClientPacket       write one client IPv4 packet to the shared TUN
//	Info                     the tunnel MTU and DNS address to advertise
type DataPlane interface {
	Reserve() ([4]byte, error)
	Release(ip [4]byte)
	AttachClientKeepLease(ip [4]byte, deliver func([]byte)) func()
	InjectClientPacket(ip [4]byte, pkt []byte)
	Info() (mtu int, dns string)
}

// gatewayProvider is an optional DataPlane extension: the tunnel gateway
// address (the server's TUN address, which is also the probe target). A data
// plane that does not implement it advertises the DNS address as gateway,
// which is the same address on the production server.
type gatewayProvider interface {
	Gateway() string
}

// authOKMessage is the ctrl-channel answer to a verified AUTH.
type authOKMessage struct {
	Type         string `json:"type"`
	SessionID    string `json:"session_id"`
	VPNIP        string `json:"vpn_ip"`
	MTU          int    `json:"mtu"`
	DNS          string `json:"dns"`
	Gateway      string `json:"gateway,omitempty"`
	SessionToken string `json:"session_token,omitempty"`
}

type authErrMessage struct {
	Type    string `json:"type"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ServerSession is one server-side PeerConnection, keyed by its derived
// server ufrag. It is unauthenticated until AUTH on ctrl succeeds; nothing is
// exposed to the data plane before that: no lease is reserved, no tun packet
// is injected, no stream is dialed and no DNS query is resolved.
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
	detach    func()

	// authMu serialises everything that decides the session's auth and lease
	// state: handleAuth (AUTH claim, lease assignment, authed), Close, handOver
	// and the revocation close. Without it Close could read hasLease/hasToken
	// while handleAuth is still writing them and miss releasing the lease
	// (review H1), and two AUTH messages could both attach a lease (review H2).
	authMu      sync.Mutex
	authClaimed bool
	closedFlag  bool

	authed    atomic.Bool
	authTimer *time.Timer
	closed    atomic.Bool
	created   time.Time

	// Lease state, written under authMu in attachLease before authed is set.
	lease    [4]byte
	hasLease bool
	token    [16]byte
	hasToken bool

	// Per-session caps (review H7): concurrent DNS resolutions and concurrent
	// s-N streams. Buffered channels used as semaphores.
	dnsSem    chan struct{}
	streamSem chan struct{}

	counters Counters
}

// errSessionClosed is returned by attachLease when the session was closed
// while it was being attached.
var errSessionClosed = errors.New("webrtc: session closed")

// ID returns the session id.
func (s *ServerSession) ID() string { return s.id }

// ClientID returns the client the ufrag resolved to.
func (s *ServerSession) ClientID() string { return s.clientID }

// PC returns the underlying PeerConnection (tests and integration).
func (s *ServerSession) PC() *pion.PeerConnection { return s.pc }

// Authed reports whether AUTH succeeded.
func (s *ServerSession) Authed() bool { return s.authed.Load() }

// Lease returns the client address assigned to the session, once AUTH passed.
func (s *ServerSession) Lease() ([4]byte, bool) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if !s.authed.Load() {
		return [4]byte{}, false
	}
	return s.lease, s.hasLease
}

// SessionToken returns the resume token handed to the client in AUTH_OK.
func (s *ServerSession) SessionToken() ([16]byte, bool) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if !s.authed.Load() {
		return [16]byte{}, false
	}
	return s.token, s.hasToken
}

// Counters returns a snapshot of the session's data-plane counters.
func (s *ServerSession) Counters() SessionCounters { return s.counters.Snapshot() }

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

// claimCtrl makes dc the session's control channel unless one is already
// bound; the first channel wins so a later duplicate cannot take over (H2).
func (s *ServerSession) claimCtrl(dc *pion.DataChannel) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctrl != nil {
		return false
	}
	s.ctrl = dc
	return true
}

// claimTun is claimCtrl for the tun channel, recording its reliability.
func (s *ServerSession) claimTun(dc *pion.DataChannel) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tun != nil {
		return false
	}
	s.tun = dc
	s.tunOrder = dc.Ordered()
	s.tunMaxRet = dc.MaxRetransmits()
	return true
}

func (s *ServerSession) onDataChannel(dc *pion.DataChannel) {
	label := dc.Label()
	switch {
	case label == "ctrl":
		// Exactly one ctrl channel: the first one is the control channel, any
		// later one is closed. Otherwise a second channel could replace the
		// authenticated one (or race it) after AUTH (review H2).
		if !s.claimCtrl(dc) {
			_ = dc.Close()
			return
		}
		dc.OnMessage(s.onCtrlMessage)
	case label == "tun":
		if !s.claimTun(dc) {
			_ = dc.Close()
			return
		}
		dc.OnMessage(func(m pion.DataChannelMessage) {
			s.onTunMessage(m.Data)
		})
		if s.listener.cfg.OnTun != nil {
			s.listener.cfg.OnTun(s)
		}
	case label == "dns":
		dc.OnMessage(func(m pion.DataChannelMessage) {
			if m.IsString {
				s.onDNSMessage(dc, m.Data)
			}
		})
	case len(label) > 2 && label[0] == 's' && label[1] == '-':
		s.onStreamChannel(dc)
	default:
		// Unknown in-band channel: ignored.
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
		if !s.authed.Load() {
			s.counters.rxUnauthed.Add(1)
			return
		}
		_ = s.SendCtrl(map[string]any{"type": "pong", "ts": nowUnix()})
	}
}

// onCtrlBinary implements a byte-counting echo for the soak test:
// [0x02][payload...] -> [0x03][uint64 total bytes][32-byte sha256 of all payload].
// Only an authenticated session is echoed (review L1).
func (s *ServerSession) onCtrlBinary(data []byte) {
	if len(data) < 1 || data[0] != ctrlBinaryEchoReq {
		return
	}
	if !s.authed.Load() {
		s.counters.rxUnauthed.Add(1)
		return
	}
	s.mu.Lock()
	s.echoBytes += uint64(len(data) - 1)
	_, _ = s.echoHash.Write(data[1:])
	total := s.echoBytes
	sum := s.echoHash.Sum(nil)
	ctrl := s.ctrl
	s.mu.Unlock()
	ack := make([]byte, 1+8+32)
	ack[0] = ctrlBinaryEchoAck
	binary.BigEndian.PutUint64(ack[1:9], total)
	copy(ack[9:], sum)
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
	// Claim the single AUTH attempt of this session: once claimed, no other
	// AUTH can pass, and Close can no longer miss the lease this one assigns.
	s.authMu.Lock()
	if s.closedFlag {
		s.authMu.Unlock()
		return
	}
	if s.authClaimed {
		s.authMu.Unlock()
		s.reject("bad_auth", "duplicate auth")
		return
	}
	s.authClaimed = true
	s.authMu.Unlock()

	if req.ClientID != s.clientID {
		s.reject("client_mismatch", "auth client does not match ufrag")
		return
	}
	// The registry is the authority on whether the client is still allowed:
	// revoked, removed or expired clients are refused, and a client whose key
	// was rotated must not keep authenticating with the old one (review H4).
	key, ok := s.listener.cfg.Registry.Key(req.ClientID)
	if !ok {
		s.reject("revoked", "client is unknown, revoked or expired")
		return
	}
	if !bytes.Equal(key, s.key) {
		s.reject("revoked", "client credentials have changed")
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

	// AUTH is verified: this is the first and only point where the session
	// gets a lease and is attached to the data plane.
	if err := s.attachLease(req.ResumeToken); err != nil {
		if errors.Is(err, errSessionClosed) {
			return
		}
		s.reject("pool_exhausted", err.Error())
		return
	}
	s.authMu.Lock()
	if s.closedFlag {
		s.authMu.Unlock()
		return
	}
	s.authed.Store(true)
	s.authMu.Unlock()
	s.stopAuthTimer()
	s.listener.authOK.Add(1)

	mtu, dns := s.listener.cfg.MTU, "10.88.0.1"
	gateway := dns
	if dp := s.listener.cfg.DataPlane; dp != nil {
		m, d := dp.Info()
		if m > 0 {
			mtu = m
		}
		if d != "" {
			dns = d
			gateway = d
		}
		if gp, ok := dp.(gatewayProvider); ok {
			if g := gp.Gateway(); g != "" {
				gateway = g
			}
		}
	}
	s.authMu.Lock()
	lease, token := s.lease, s.token
	s.authMu.Unlock()
	_ = s.SendCtrl(authOKMessage{
		Type:         "auth_ok",
		SessionID:    s.id,
		VPNIP:        FormatIPv4(lease),
		MTU:          mtu,
		DNS:          dns,
		Gateway:      gateway,
		SessionToken: hex.EncodeToString(token[:]),
	})
	if s.listener.cfg.OnAuth != nil {
		s.listener.cfg.OnAuth(s)
	}
}

// attachLease gives the session its client address and attaches it to the
// data plane. A resume token from a live (or recently closed) session of the
// same client wins over a fresh allocation; the previous session is detached
// and closed without releasing the address. The lease and token are recorded
// under authMu, so Close either sees them (and releases the lease) or wins
// first and attachLease rolls back (review H1).
func (s *ServerSession) attachLease(resumeToken string) error {
	l := s.listener
	dp := l.cfg.DataPlane
	if dp == nil {
		// No data plane (spike tests): advertise a fixed address.
		s.authMu.Lock()
		s.lease = [4]byte{10, 88, 0, 2}
		s.hasLease = true
		s.authMu.Unlock()
		return nil
	}
	if tok, ok := parseSessionToken(resumeToken); ok {
		if newTok, lease, old, claimed := l.shared.claimToken(tok, s.clientID, s, dp); claimed {
			s.authMu.Lock()
			if s.closedFlag {
				s.authMu.Unlock()
				l.shared.dropToken(newTok, s)
				if old != nil && old != s {
					old.handOver()
				}
				return errSessionClosed
			}
			s.lease, s.hasLease = lease, true
			s.token, s.hasToken = newTok, true
			s.authMu.Unlock()
			if old != nil && old != s {
				old.handOver()
			}
			s.attachDataPlane()
			s.counters.resumeHits.Add(1)
			return nil
		}
	}
	lease, err := dp.Reserve()
	if err != nil {
		return err
	}
	tok := randomToken()
	l.shared.registerToken(tok, s, lease, dp)
	s.authMu.Lock()
	if s.closedFlag {
		s.authMu.Unlock()
		l.shared.dropToken(tok, s)
		return errSessionClosed
	}
	s.lease, s.hasLease = lease, true
	s.token, s.hasToken = tok, true
	s.authMu.Unlock()
	s.attachDataPlane()
	return nil
}

func (s *ServerSession) attachDataPlane() {
	dp := s.listener.cfg.DataPlane
	if dp == nil {
		return
	}
	detach := dp.AttachClientKeepLease(s.lease, s.deliverTun)
	s.mu.Lock()
	s.detach = detach
	s.mu.Unlock()
}

func (s *ServerSession) detachDataPlane() {
	s.mu.Lock()
	d := s.detach
	s.detach = nil
	s.mu.Unlock()
	if d != nil {
		d()
	}
}

// reject sends an auth_err and closes the session shortly after, so the
// message has a chance to leave the SCTP queue.
func (s *ServerSession) reject(code, msg string) {
	s.listener.countReject(code)
	_ = s.SendCtrl(authErrMessage{Type: "auth_err", Code: code, Message: msg})
	s.stopAuthTimer()
	go func() {
		time.Sleep(150 * time.Millisecond)
		s.Close()
	}()
}

// claimClose marks the session closed and returns the lease it held. Only the
// first caller gets ok=true.
func (s *ServerSession) claimClose() (tok [16]byte, hasToken bool, lease [4]byte, hasLease bool, ok bool) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if s.closedFlag {
		return tok, false, lease, false, false
	}
	s.closedFlag = true
	s.closed.Store(true)
	return s.token, s.hasToken, s.lease, s.hasLease, true
}

// Close closes the PeerConnection, detaches from the data plane and leaves
// the lease reserved for the resume grace period (releaseTokenLater).
func (s *ServerSession) Close() error {
	tok, hasToken, _, hasLease, ok := s.claimClose()
	if !ok {
		return nil
	}
	s.stopAuthTimer()
	s.listener.removeSession(s)
	s.detachDataPlane()
	if hasLease && hasToken && s.listener.cfg.DataPlane != nil {
		s.listener.shared.releaseTokenLater(tok, s, s.listener.resumeGrace())
	}
	return s.pc.Close()
}

// closeNow closes the session and releases its lease immediately, without a
// resume grace (per-client eviction, review H3).
func (s *ServerSession) closeNow() {
	tok, hasToken, _, hasLease, ok := s.claimClose()
	if !ok {
		return
	}
	s.stopAuthTimer()
	s.listener.removeSession(s)
	s.detachDataPlane()
	if hasLease && hasToken && s.listener.cfg.DataPlane != nil {
		s.listener.shared.dropToken(tok, s)
	}
	_ = s.pc.Close()
}

// closeRevoked closes the session of a revoked (or removed) client and
// releases its lease at once (review H4).
func (s *ServerSession) closeRevoked() { s.closeNow() }

// handOver closes the session because a resumed session claimed its lease:
// the data-plane attachment is removed but the lease stays reserved and the
// token already belongs to the new session.
func (s *ServerSession) handOver() {
	if _, _, _, _, ok := s.claimClose(); !ok {
		return
	}
	s.stopAuthTimer()
	s.listener.removeSession(s)
	s.detachDataPlane()
	_ = s.pc.Close()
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

func randomToken() [16]byte {
	var t [16]byte
	_, _ = rand.Read(t[:])
	return t
}

func parseSessionToken(s string) ([16]byte, bool) {
	var t [16]byte
	if len(s) != 32 {
		return t, false
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		return t, false
	}
	copy(t[:], b)
	return t, true
}

// FormatIPv4 renders a 4-byte address as a dotted quad.
func FormatIPv4(b [4]byte) string {
	return fmt.Sprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3])
}
