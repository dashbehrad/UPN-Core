package webrtc

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/dtls/v3/pkg/protocol/handshake"
	"github.com/pion/ice/v4"
	"github.com/pion/transport/v5"
	pion "github.com/pion/webrtc/v4"
	"github.com/upn-network/upn/core/go/internal/clienthello"
	"github.com/upn-network/upn/core/go/internal/smarttun"
)

// AuthOK is the server's answer to a successful AUTH.
type AuthOK struct {
	Type      string `json:"type"`
	SessionID string `json:"session_id"`
	VPNIP     string `json:"vpn_ip"`
	MTU       int    `json:"mtu"`
	DNS       string `json:"dns"`
	// Gateway is the tunnel gateway address the server advertises. Clients
	// probe it over the tun channel to prove the data plane; servers that do
	// not send it fall back to the x.y.z.1 convention (review M8).
	Gateway string `json:"gateway,omitempty"`
	// SessionToken is the resume token: pass it as DialConfig.ResumeToken
	// after a network change to get the same lease back.
	SessionToken string `json:"session_token,omitempty"`
}

type authErr struct {
	Type    string `json:"type"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// DialConfig configures the client side.
type DialConfig struct {
	Endpoint        Endpoint
	ClientID        string
	Key             []byte // credential key K (see CredentialKey)
	Now             func() time.Time
	MTU             int
	Timeouts        Timeouts
	IncludeLoopback bool
	InterfaceFilter func(string) bool
	AuthTimeout     time.Duration // default 15 s
	TunOpenTimeout  time.Duration // default 5 s
	// LocalIP, when non-nil, binds the client's UDP socket to that local IPv4
	// address instead of 0.0.0.0. Android needs this: the socket must sit on
	// the physical interface's address, and a bound socket also keeps pion's
	// UDPMux from having to enumerate interfaces to find its listen address.
	LocalIP net.IP
	// Net, when non-nil, replaces the transport.Net pion uses for interface
	// enumeration (see FixedNet).
	Net transport.Net
	// ProtectFD, when non-nil, is called with the file descriptor of the
	// outer UDP socket right after it is created and before any packet is
	// sent. On Android it calls VpnService.protect(fd); a non-nil error
	// aborts the dial and closes the socket.
	ProtectFD func(fd int) error

	// ResumeToken is a previous session's AuthOK.SessionToken. When the
	// server still holds the lease (live session or within its resume grace)
	// the new session takes the same client address over.
	ResumeToken string
	// Slot selects one of the client's CredentialSlots (0..CredentialSlots-1,
	// default 0). A session that resumes must use a different slot from the
	// session it is taking over from, so its ufrag is new to the listener.
	Slot int
	// DTLSMimicry, when true, replaces the DTLS ClientHello with a captured
	// browser ClientHello (internal/dtlsmimic, adapted from
	// Psiphon-Labs/covert-dtls), so a DPI box that fingerprints the handshake
	// sees a Chrome/Firefox DTLS 1.2 hello instead of pion's. The family is
	// chosen by ClientHelloProfile ("auto", "chrome", "firefox"); "off"
	// disables it. The server side is unchanged: only the client's
	// ClientHello is mimicked.
	DTLSMimicry bool
	// ClientHelloProfile selects the browser family of the mimicked
	// ClientHello: "auto" (default: Chrome or Firefox, random per session),
	// "chrome", "firefox" or "off". Only used when DTLSMimicry is true.
	ClientHelloProfile string
	// ClientHelloHook, when set, replaces the DTLS ClientHello message before
	// it is sent. DTLSMimicry sets it; tests and experiments can set it
	// directly.
	ClientHelloHook func(handshake.MessageClientHello) handshake.Message
	// SmartTun, when non-nil and not resolved to "off", turns on Smart TUN
	// shaping for this session: the outer UDP socket is wrapped by the
	// smarttun shaper (DTLS handshake fragments, optional reverse order,
	// fake low-TTL ClientHello, junk datagrams) and the DTLS handshake MTU
	// is set from SmartTun.HandshakeMTU. Nil or "off" is plain TUN.
	SmartTun *smarttun.Config
	// OnStage, when set, is called as the session progresses with the
	// transportiface.Stage* values: endpoint_reachable (UDP socket bound and
	// local description installed), session_establishing (STUN/DTLS in
	// progress), authenticated (AUTH_OK received), tun_open (tun channel open).
	// It is called from Dial's goroutine.
	OnStage func(stage string)

	// authMutate is a test hook that lets a test tamper with the AUTH message
	// before it is sent (wrong MAC, wrong fingerprint, stale timestamp).
	authMutate func(*AuthRequest)
	// skipAuth is a test hook: open the channels without sending AUTH, to
	// prove the server forwards nothing before AUTH_OK.
	skipAuth bool
}

// Session is one client-side WebRTC session.
type Session struct {
	endpoint Endpoint
	pc       *pion.PeerConnection
	ctrl     *pion.DataChannel
	tun      *pion.DataChannel
	creds    Creds
	identity *Identity
	mux      *ice.UDPMuxDefault
	slot     int

	Auth AuthOK

	mu        sync.Mutex
	tunOrder  bool
	tunMaxRet *uint16
	onTun     func([]byte)

	echoMu   sync.Mutex
	echoLast *echoAck
	echoWake chan struct{}

	dns     *pion.DataChannel
	dnsMu   sync.Mutex
	dnsWait map[uint32]chan DNSReply
	dnsSeq  atomic.Uint32

	streamSeq atomic.Uint32

	// probe and ping state (client-side liveness checks)
	probeMu sync.Mutex
	probeCh chan []byte
	pingMu  sync.Mutex
	pingCh  chan pingReply
	pingSeq atomic.Uint32

	counters  clientCounters
	createdAt time.Time

	closed    atomic.Bool
	closeOnce sync.Once
	doneOnce  sync.Once
	done      chan struct{}
}

type echoAck struct {
	total uint64
	sum   [32]byte
}

type pingReply struct {
	seq uint32
	at  time.Time
}

// Dial performs the Direct-style session setup: derive the credentials,
// synthesize the server's description, start ICE, authenticate on ctrl, open
// the tun channel. It returns only after AUTH_OK and an open tun channel.
func Dial(ctx context.Context, cfg DialConfig) (*Session, error) {
	if err := cfg.Endpoint.Validate(); err != nil {
		return nil, err
	}
	if cfg.ClientID == "" || len(cfg.Key) == 0 {
		return nil, errors.New("webrtc: dial needs client id and credential key")
	}
	if cfg.Slot < 0 || cfg.Slot >= CredentialSlots {
		return nil, fmt.Errorf("webrtc: slot %d out of range 0..%d", cfg.Slot, CredentialSlots-1)
	}
	if cfg.AuthTimeout <= 0 {
		cfg.AuthTimeout = 15 * time.Second
	}
	if cfg.TunOpenTimeout <= 0 {
		cfg.TunOpenTimeout = 5 * time.Second
	}
	now := time.Now()
	if cfg.Now != nil {
		now = cfg.Now()
	}
	ident, err := NewIdentity("upn-webrtc-client")
	if err != nil {
		return nil, err
	}
	creds := DeriveCredentialsSlot(cfg.ClientID, cfg.Key, WindowFor(now), cfg.Slot)
	if cfg.DTLSMimicry && cfg.ClientHelloHook == nil {
		profile, err := clienthello.Normalize(cfg.ClientHelloProfile)
		if err != nil {
			return nil, err
		}
		if profile != clienthello.Off {
			hook, err := newMimicryHook(profile)
			if err != nil {
				return nil, err
			}
			cfg.ClientHelloHook = hook
		}
	}
	// The client owns its UDP socket so it can size the kernel buffers: the
	// default ~208 KiB receive buffer overflows under a tun burst (measured in
	// TestLossShimTun: 7 % silent loss at 2000 x 1 KiB back to back), and SCTP
	// cannot tell that loss from network loss. A per-session UDPMux is how pion
	// lets the caller supply the socket.
	bindIP := net.IPv4zero
	if cfg.LocalIP != nil {
		v4 := cfg.LocalIP.To4()
		if v4 == nil {
			return nil, fmt.Errorf("webrtc: LocalIP %v is not an IPv4 address", cfg.LocalIP)
		}
		bindIP = v4
	}
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: bindIP})
	if err != nil {
		return nil, fmt.Errorf("webrtc: client udp socket: %w", err)
	}
	// The outer UDP socket is the only socket this transport opens (ICE is
	// UDP4 only, no TCP mux, no TURN/STUN servers, mDNS off). On Android it
	// must be protected from the VPN before it sends anything, or its packets
	// would be routed back into the tunnel.
	if cfg.ProtectFD != nil {
		if err := protectSocketFD(udpConn, cfg.ProtectFD); err != nil {
			_ = udpConn.Close()
			return nil, fmt.Errorf("webrtc: protect client udp socket: %w", err)
		}
	}
	_ = udpConn.SetReadBuffer(socketReadBuffer)
	_ = udpConn.SetWriteBuffer(socketWriteBuffer)
	// Smart TUN: wrap the outer UDP socket so the DTLS handshake written to
	// it is fragmented, optionally reordered, and preceded by junk and/or a
	// low-TTL fake ClientHello. Reads and non-handshake writes pass through.
	var outer net.PacketConn = udpConn
	var handshakeMTU int
	if cfg.SmartTun != nil {
		eff := cfg.SmartTun.Effective(runtime.GOOS)
		if eff.Strategy != smarttun.StrategyOff {
			shaped, _ := smarttun.New(udpConn, eff, runtime.GOOS, smarttun.Options{
				Fake: smartFakeProvider(cfg.ClientHelloProfile),
			})
			outer = shaped
			handshakeMTU = eff.HandshakeMTU
		}
	}
	mux := ice.NewUDPMuxDefault(ice.UDPMuxParams{UDPConn: outer, Net: cfg.Net})
	se := newSettingEngine(creds.ClientUfrag, creds.ClientPwd, EngineConfig{
		MTU:             cfg.MTU,
		Timeouts:        cfg.Timeouts,
		IncludeLoopback: cfg.IncludeLoopback,
		InterfaceFilter: cfg.InterfaceFilter,
		UDPMux:          mux,
		Net:             cfg.Net,
		ClientHelloHook: cfg.ClientHelloHook,
		HandshakeMTU:    handshakeMTU,
	}, false)
	api := pion.NewAPI(pion.WithSettingEngine(se))
	pc, err := api.NewPeerConnection(pion.Configuration{
		Certificates: []pion.Certificate{*ident.Cert},
	})
	if err != nil {
		_ = mux.Close()
		return nil, fmt.Errorf("webrtc: client peer connection: %w", err)
	}
	cleanup := func() {
		_ = pc.Close()
		_ = mux.Close()
	}
	s := &Session{
		endpoint:  cfg.Endpoint,
		pc:        pc,
		creds:     creds,
		identity:  ident,
		mux:       mux,
		slot:      cfg.Slot,
		echoWake:  make(chan struct{}),
		dnsWait:   make(map[uint32]chan DNSReply),
		done:      make(chan struct{}),
		createdAt: now,
	}
	ordered := true
	ctrl, err := pc.CreateDataChannel("ctrl", &pion.DataChannelInit{Ordered: &ordered})
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("webrtc: create ctrl: %w", err)
	}
	s.ctrl = ctrl

	authOKCh := make(chan AuthOK, 1)
	authErrCh := make(chan error, 1)
	openCh := make(chan struct{}, 1)
	failCh := make(chan error, 1)

	ctrl.OnOpen(func() {
		select {
		case openCh <- struct{}{}:
		default:
		}
	})
	ctrl.OnClose(func() { s.peerGone("ctrl channel closed") })
	ctrl.OnMessage(func(m pion.DataChannelMessage) {
		if !m.IsString {
			s.onCtrlBinary(m.Data)
			return
		}
		var head struct {
			Type string `json:"type"`
			Seq  uint32 `json:"seq"`
		}
		if err := json.Unmarshal(m.Data, &head); err != nil {
			return
		}
		switch head.Type {
		case "auth_ok":
			var ok AuthOK
			if json.Unmarshal(m.Data, &ok) == nil {
				select {
				case authOKCh <- ok:
				default:
				}
			}
		case "auth_err":
			var e authErr
			_ = json.Unmarshal(m.Data, &e)
			select {
			case authErrCh <- &AuthRejectedError{Code: e.Code, Message: e.Message}:
			default:
			}
		case "pong":
			s.counters.ctrlPongs.Add(1)
			s.pingMu.Lock()
			ch := s.pingCh
			s.pingMu.Unlock()
			if ch != nil {
				select {
				case ch <- pingReply{seq: head.Seq, at: time.Now()}:
				default:
				}
			}
		}
	})
	// A stall longer than the ICE disconnected timeout leaves the PeerConnection
	// in the disconnected state: ICE is no longer exchanging checks, so the
	// session can neither send nor receive until the network comes back, and
	// pion would only declare it failed one failed-timeout later. Treat it as
	// dead right away: Done() fires, the controller closes the session and
	// redials on fresh sockets with the resume token, so a short network change
	// costs a reconnect instead of a dead tunnel (see docs §8, M6).
	pc.OnConnectionStateChange(func(state pion.PeerConnectionState) {
		switch state {
		case pion.PeerConnectionStateFailed, pion.PeerConnectionStateClosed, pion.PeerConnectionStateDisconnected:
			s.closeDone()
			select {
			case failCh <- fmt.Errorf("webrtc: peer connection %s", state):
			default:
			}
		}
	})

	offer, err := pc.CreateOffer(nil)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("webrtc: create offer: %w", err)
	}
	if err := pc.SetLocalDescription(offer); err != nil {
		cleanup()
		return nil, fmt.Errorf("webrtc: set local description: %w", err)
	}
	answer := pion.SessionDescription{Type: pion.SDPTypeAnswer, SDP: SynthesizeServerDescription(cfg.Endpoint, creds.ServerUfrag, creds.ServerPwd)}
	if err := pc.SetRemoteDescription(answer); err != nil {
		cleanup()
		return nil, fmt.Errorf("webrtc: set remote description: %w", err)
	}
	// The UDP socket is bound and the local description is installed: the
	// endpoint is reachable as far as the client can tell locally, nothing has
	// been heard from the server yet.
	if cfg.OnStage != nil {
		cfg.OnStage("endpoint_reachable")
		cfg.OnStage("session_establishing")
	}

	// Wait for ctrl to open, then send AUTH.
	authTimer := time.NewTimer(cfg.AuthTimeout)
	defer authTimer.Stop()
	select {
	case <-openCh:
	case err := <-failCh:
		cleanup()
		return nil, err
	case <-authTimer.C:
		cleanup()
		return nil, errors.New("webrtc: ctrl channel did not open in time")
	case <-ctx.Done():
		cleanup()
		return nil, ctx.Err()
	}

	if !cfg.skipAuth {
		req := AuthRequest{
			Type:      "auth",
			V:         2,
			ClientID:  cfg.ClientID,
			SessionID: randomID(),
			CliFP:     ident.Fingerprint,
			SrvFP:     NormalizeFingerprint(cfg.Endpoint.Fingerprint),
			TS:        now.Unix(),
		}
		req.ResumeToken = cfg.ResumeToken
		req.MAC = hex.EncodeToString(AuthMAC(cfg.Key, req.ClientID, req.SessionID, req.CliFP, req.SrvFP, req.TS))
		if cfg.authMutate != nil {
			cfg.authMutate(&req)
		}
		body, err := json.Marshal(req)
		if err != nil {
			cleanup()
			return nil, err
		}
		if err := ctrl.SendText(string(body)); err != nil {
			cleanup()
			return nil, fmt.Errorf("webrtc: send auth: %w", err)
		}

		select {
		case ok := <-authOKCh:
			s.Auth = ok
		case err := <-authErrCh:
			cleanup()
			return nil, err
		case err := <-failCh:
			cleanup()
			return nil, err
		case <-authTimer.C:
			cleanup()
			return nil, errors.New("webrtc: no AUTH_OK in time")
		case <-ctx.Done():
			cleanup()
			return nil, ctx.Err()
		}
	}
	if cfg.OnStage != nil {
		cfg.OnStage("authenticated")
	}

	// AUTH_OK received: open the tun channel in-band with the reliability
	// parameters the plan requires (unreliable, unordered).
	f := false
	var zero uint16
	tun, err := pc.CreateDataChannel("tun", &pion.DataChannelInit{Ordered: &f, MaxRetransmits: &zero})
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("webrtc: create tun: %w", err)
	}
	s.tun = tun
	s.tunOrder = tun.Ordered()
	s.tunMaxRet = tun.MaxRetransmits()
	tunOpen := make(chan struct{}, 1)
	tun.OnOpen(func() {
		select {
		case tunOpen <- struct{}{}:
		default:
		}
	})
	tun.OnClose(func() { s.peerGone("tun channel closed") })
	tun.OnMessage(func(m pion.DataChannelMessage) {
		s.deliverTun(m.Data)
	})
	tunTimer := time.NewTimer(cfg.TunOpenTimeout)
	defer tunTimer.Stop()
	select {
	case <-tunOpen:
	case err := <-failCh:
		cleanup()
		return nil, err
	case <-tunTimer.C:
		cleanup()
		return nil, errors.New("webrtc: tun channel did not open in time")
	case <-ctx.Done():
		cleanup()
		return nil, ctx.Err()
	}

	// The dns channel is opened in-band after tun, ordered and reliable: DNS
	// messages are small and must not be dropped.
	dnsDC, err := pc.CreateDataChannel("dns", &pion.DataChannelInit{Ordered: &ordered})
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("webrtc: create dns: %w", err)
	}
	s.dns = dnsDC
	dnsDC.OnMessage(s.onDNSMessage)
	dnsOpen := make(chan struct{}, 1)
	dnsDC.OnOpen(func() {
		select {
		case dnsOpen <- struct{}{}:
		default:
		}
	})
	dnsTimer := time.NewTimer(cfg.TunOpenTimeout)
	defer dnsTimer.Stop()
	select {
	case <-dnsOpen:
	case err := <-failCh:
		cleanup()
		return nil, err
	case <-dnsTimer.C:
		cleanup()
		return nil, errors.New("webrtc: dns channel did not open in time")
	case <-ctx.Done():
		cleanup()
		return nil, ctx.Err()
	}
	if cfg.OnStage != nil {
		cfg.OnStage("tun_open")
	}
	return s, nil
}

func (s *Session) onCtrlBinary(data []byte) {
	if len(data) != 1+8+32 || data[0] != ctrlBinaryEchoAck {
		return
	}
	var a echoAck
	a.total = binary.BigEndian.Uint64(data[1:9])
	copy(a.sum[:], data[9:])
	s.echoMu.Lock()
	s.echoLast = &a
	close(s.echoWake)
	s.echoWake = make(chan struct{})
	s.echoMu.Unlock()
}

// PC returns the underlying PeerConnection.
func (s *Session) PC() *pion.PeerConnection { return s.pc }

// Creds returns the derived credentials used by this session.
func (s *Session) Creds() Creds { return s.creds }

// Identity returns the client's ephemeral DTLS identity.
func (s *Session) Identity() *Identity { return s.identity }

// Tun returns the tun data channel.
func (s *Session) Tun() *pion.DataChannel { return s.tun }

// Ctrl returns the ctrl data channel.
func (s *Session) Ctrl() *pion.DataChannel { return s.ctrl }

// TunReliability reports what the client side sees for the tun channel.
func (s *Session) TunReliability() (ordered bool, maxRetransmits *uint16) {
	return s.tunOrder, s.tunMaxRet
}

// OnTun registers the callback for packets arriving on the tun channel.
func (s *Session) OnTun(f func([]byte)) {
	s.mu.Lock()
	s.onTun = f
	s.mu.Unlock()
}

// SendTun sends one packet on the tun channel, dropping it when the buffer is
// above the high-water mark.
func (s *Session) SendTun(p []byte) error {
	if s.tun.BufferedAmount() > tunHighWater {
		s.counters.tunTxDropped.Add(1)
		return ErrBackpressure
	}
	if err := s.tun.Send(p); err != nil {
		s.counters.tunTxDropped.Add(1)
		return err
	}
	s.counters.tunTxFrames.Add(1)
	s.counters.tunTxBytes.Add(uint64(len(p)))
	return nil
}

// SendEcho sends one chunk for the server's byte-counting echo (soak test).
func (s *Session) SendEcho(payload []byte) error {
	buf := make([]byte, 1+len(payload))
	buf[0] = ctrlBinaryEchoReq
	copy(buf[1:], payload)
	return s.ctrl.Send(buf)
}

// WaitEcho waits for an echo ack with at least the given total byte count.
func (s *Session) WaitEcho(ctx context.Context, atLeast uint64) (uint64, [32]byte, error) {
	var zero [32]byte
	for {
		s.echoMu.Lock()
		last := s.echoLast
		wake := s.echoWake
		s.echoMu.Unlock()
		if last != nil && last.total >= atLeast {
			return last.total, last.sum, nil
		}
		select {
		case <-wake:
		case <-ctx.Done():
			return 0, zero, ctx.Err()
		}
	}
}

// Close closes the PeerConnection.
func (s *Session) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.closeDone()
		err = s.pc.Close()
		if s.mux != nil {
			_ = s.mux.Close()
		}
	})
	return err
}
