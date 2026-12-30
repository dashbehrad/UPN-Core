package webrtc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"time"

	pion "github.com/pion/webrtc/v4"
)

// Stream framing (frameData/frameClose/frameReset/frameCredit) lives in
// stream.go together with dcStream, which implements the per-stream window.
const (
	// streamChunk is the read size on both ends. It is below the 16 KiB SCTP
	// max message size set in settings.go and below the 12 KiB the plan picked
	// to keep one chunk inside one SCTP user message on the wire.
	streamChunk = 12 << 10

	relayIdleTimeout  = 15 * time.Minute
	dnsResolveTimeout = 5 * time.Second

	// Per-session concurrency caps (review H7): one client cannot make the
	// server spawn unbounded DNS goroutines or stream relays. Excess requests
	// are refused immediately instead of queued.
	maxConcurrentDNS     = 64
	maxConcurrentStreams = 256
)

// Stream errors mapped to the open reply's "code" field.
var (
	ErrInvalidTarget     = errors.New("webrtc: invalid stream target")
	ErrDestinationDenied = errors.New("webrtc: destination denied by policy")
	ErrDialFailed        = errors.New("webrtc: stream dial failed")
)

// StreamOpener dials an s-N stream target ("host:port"). It is implemented by
// StreamDialer in server_adapter.go.
type StreamOpener interface {
	OpenStream(ctx context.Context, target string) (net.Conn, error)
}

// Resolver answers dns channel queries. Implemented by UpstreamResolver in
// server_adapter.go.
type Resolver interface {
	Resolve(ctx context.Context, name string, qtype uint16) (DNSReply, error)
}

// DNSQuery is the dns channel request (JSON text message).
type DNSQuery struct {
	ID    uint32 `json:"id"`
	Name  string `json:"name"`
	QType uint16 `json:"qtype"`
}

// DNSReply is the dns channel answer (JSON text message).
type DNSReply struct {
	ID      uint32      `json:"id"`
	RCode   int         `json:"rcode"`
	Answers []DNSRecord `json:"answers,omitempty"`
	Error   string      `json:"error,omitempty"`
}

// DNSRecord is one answer record. Data is a printable form: dotted quad for
// A, address for AAAA, a domain name for CNAME/NS/PTR/MX/SRV, joined strings
// for TXT and hex otherwise.
type DNSRecord struct {
	Name string `json:"name"`
	Type uint16 `json:"type"`
	TTL  uint32 `json:"ttl"`
	Data string `json:"data"`
}

// StreamError is returned by OpenStream when the server refuses or fails to
// dial the target.
type StreamError struct {
	Code    string
	Message string
}

func (e *StreamError) Error() string {
	return fmt.Sprintf("webrtc: stream open failed: %s (%s)", e.Code, e.Message)
}

// ---------------------------------------------------------------------------
// Server side: tun channel

// onTunMessage handles one client tun packet. Before AUTH the packet is only
// counted: it is never validated against a lease (there is none) and never
// injected into the data plane.
func (s *ServerSession) onTunMessage(p []byte) {
	if !s.authed.Load() {
		s.counters.rxUnauthed.Add(1)
		return
	}
	s.counters.rxFrames.Add(1)
	s.counters.rxBytes.Add(uint64(len(p)))
	if hook := s.listener.cfg.OnTunMessage; hook != nil {
		hook(s, p)
		return
	}
	if len(p) < 20 || p[0]>>4 != 4 {
		s.counters.rxInvalid.Add(1)
		return
	}
	var src [4]byte
	copy(src[:], p[12:16])
	if src != s.lease {
		s.counters.rxSrcMismatch.Add(1)
		return
	}
	if dp := s.listener.cfg.DataPlane; dp != nil {
		dp.InjectClientPacket(s.lease, p)
	}
}

// deliverTun is the data plane's callback for packets addressed to this
// session's lease. It runs on the data plane's reader goroutine, so it never
// blocks: packets are dropped when the channel is not open or its send buffer
// is above the high-water mark.
func (s *ServerSession) deliverTun(p []byte) {
	if !s.authed.Load() || s.closed.Load() {
		return
	}
	s.mu.Lock()
	dc := s.tun
	s.mu.Unlock()
	if dc == nil || dc.ReadyState() != pion.DataChannelStateOpen {
		s.counters.txDroppedNoChannel.Add(1)
		return
	}
	if dc.BufferedAmount() > tunHighWater {
		s.counters.txDroppedBackpressure.Add(1)
		return
	}
	if err := dc.Send(p); err != nil {
		s.counters.txErrors.Add(1)
		return
	}
	s.counters.txFrames.Add(1)
	s.counters.txBytes.Add(uint64(len(p)))
}

// ---------------------------------------------------------------------------
// Server side: dns channel

func (s *ServerSession) onDNSMessage(dc *pion.DataChannel, data []byte) {
	if !s.authed.Load() {
		s.counters.rxUnauthed.Add(1)
		return
	}
	s.counters.dnsQueries.Add(1)
	var q DNSQuery
	if err := json.Unmarshal(data, &q); err != nil {
		s.counters.dnsFailures.Add(1)
		s.sendDNSReply(dc, DNSReply{RCode: 1, Error: "bad_query"})
		return
	}
	select {
	case s.dnsSem <- struct{}{}:
	default:
		s.counters.dnsFailures.Add(1)
		s.sendDNSReply(dc, DNSReply{ID: q.ID, RCode: 2, Error: "overloaded"})
		return
	}
	go func() {
		defer func() { <-s.dnsSem }()
		s.serveDNS(dc, q)
	}()
}

func (s *ServerSession) serveDNS(dc *pion.DataChannel, q DNSQuery) {
	r := s.listener.cfg.Resolver
	if r == nil {
		s.counters.dnsFailures.Add(1)
		s.sendDNSReply(dc, DNSReply{ID: q.ID, RCode: 2, Error: "dns_unavailable"})
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), dnsResolveTimeout)
	defer cancel()
	reply, err := r.Resolve(ctx, q.Name, q.QType)
	if err != nil {
		s.counters.dnsFailures.Add(1)
		reply.Error = err.Error()
	}
	reply.ID = q.ID
	s.sendDNSReply(dc, reply)
}

func (s *ServerSession) sendDNSReply(dc *pion.DataChannel, reply DNSReply) {
	b, err := json.Marshal(reply)
	if err != nil {
		return
	}
	if err := dc.SendText(string(b)); err != nil {
		s.counters.dnsFailures.Add(1)
	}
}

// ---------------------------------------------------------------------------
// Server side: s-N streams

type streamOpenRequest struct {
	Type   string `json:"type"`
	Target string `json:"target"`
}

type streamOpenReply struct {
	Type    string `json:"type"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

// onStreamChannel serves one s-N data channel: wait for the open request, dial
// the target through the configured StreamOpener, then relay bytes. The
// stream wrapper installs the message handler synchronously here, before the
// goroutine that serves the stream runs, so the open request cannot arrive
// before anyone is listening for it.
func (s *ServerSession) onStreamChannel(dc *pion.DataChannel) {
	select {
	case s.streamSem <- struct{}{}:
	default:
		s.counters.streamsFailed.Add(1)
		_ = dc.Close()
		return
	}
	ds := newDCStream(dc, streamWindow)
	openCh := make(chan []byte, 1)
	ds.onText = func(b []byte) {
		select {
		case openCh <- append([]byte(nil), b...):
		default:
		}
	}
	go func() {
		defer func() { <-s.streamSem }()
		s.serveStream(ds, openCh)
	}()
}

// serveStream runs one s-N relay. Every return path closes the data channel,
// so the stream slot and the client-side stream end even when the handler
// stops early (review H8).
func (s *ServerSession) serveStream(ds *dcStream, openCh chan []byte) {
	dc := ds.dc
	sendReply := func(r streamOpenReply) bool {
		b, err := json.Marshal(r)
		if err != nil {
			return false
		}
		return dc.SendText(string(b)) == nil
	}

	var first []byte
	select {
	case first = <-openCh:
	case <-ds.closedCh:
		return
	case <-time.After(30 * time.Second):
		_ = dc.Close()
		return
	}
	if !s.authed.Load() {
		// No forwarding before AUTH: the open request is answered with an
		// error and the channel is closed. Answering only after the request
		// arrives also means the client has its handlers registered before
		// the first message can be delivered.
		s.counters.rxUnauthed.Add(1)
		sendReply(streamOpenReply{Type: "error", Code: "not_authenticated", Message: "AUTH has not succeeded"})
		time.Sleep(150 * time.Millisecond)
		_ = dc.Close()
		return
	}
	var req streamOpenRequest
	if err := json.Unmarshal(first, &req); err != nil || req.Type != "open" {
		s.counters.streamsFailed.Add(1)
		sendReply(streamOpenReply{Type: "error", Code: "bad_request", Message: "expected {\"type\":\"open\",\"target\":\"host:port\"}"})
		_ = dc.Close()
		return
	}
	opener := s.listener.cfg.Streams
	if opener == nil {
		s.counters.streamsFailed.Add(1)
		sendReply(streamOpenReply{Type: "error", Code: "streams_unavailable", Message: "streams are not enabled on this server"})
		_ = dc.Close()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	conn, err := opener.OpenStream(ctx, req.Target)
	cancel()
	if err != nil {
		code := "dial_failed"
		switch {
		case errors.Is(err, ErrDestinationDenied):
			code = "destination_denied"
			s.counters.streamsDenied.Add(1)
		case errors.Is(err, ErrInvalidTarget):
			code = "invalid_target"
			s.counters.streamsFailed.Add(1)
		default:
			s.counters.streamsFailed.Add(1)
		}
		sendReply(streamOpenReply{Type: "error", Code: code, Message: err.Error()})
		_ = dc.Close()
		return
	}
	s.counters.streamsOpened.Add(1)
	if !sendReply(streamOpenReply{Type: "open_ok"}) {
		_ = conn.Close()
		s.counters.streamsFailed.Add(1)
		_ = dc.Close()
		return
	}
	s.relayStream(ds, conn)
}

// relayStream copies bytes between the data stream and the target connection
// until both directions finish, either side resets, the channel closes or
// relayIdleTimeout passes with no traffic in either direction. Flow control is
// dcStream's: the client -> target direction runs in this goroutine, the
// target -> client direction in a pump goroutine, and both block on the
// per-stream window instead of buffering without bound.
func (s *ServerSession) relayStream(ds *dcStream, conn net.Conn) {
	var lastActivity atomic.Int64
	touch := func() { lastActivity.Store(time.Now().UnixNano()) }
	touch()
	watchdogDone := make(chan struct{})
	defer close(watchdogDone)
	go func() {
		t := time.NewTicker(relayIdleTimeout / 4)
		defer t.Stop()
		for {
			select {
			case <-watchdogDone:
				return
			case now := <-t.C:
				if now.Sub(time.Unix(0, lastActivity.Load())) > relayIdleTimeout {
					_ = conn.Close()
					_ = ds.Reset()
					return
				}
			}
		}
	}()

	pumpDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		buf := make([]byte, streamChunk)
		for {
			n, rerr := conn.Read(buf)
			if n > 0 {
				touch()
				if _, werr := ds.Write(buf[:n]); werr != nil {
					return
				}
				s.counters.streamBytesDown.Add(uint64(n))
			}
			if rerr != nil {
				if rerr == io.EOF {
					_ = ds.CloseWrite()
				} else {
					_ = ds.Reset()
				}
				return
			}
		}
	}()

	buf := make([]byte, streamChunk)
	for {
		n, rerr := ds.Read(buf)
		if n > 0 {
			touch()
			if _, werr := conn.Write(buf[:n]); werr != nil {
				_ = conn.Close()
				_ = ds.Reset()
				break
			}
			s.counters.streamBytesUp.Add(uint64(n))
		}
		if rerr != nil {
			if rerr == io.EOF && !ds.peerGone() {
				// The client half-closed; the target can still finish.
				if cw, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				} else {
					_ = conn.Close()
				}
			} else {
				_ = conn.Close()
			}
			break
		}
	}
	<-pumpDone
	_ = conn.Close()
	_ = ds.Close()
}

// ---------------------------------------------------------------------------
// Client side: dns channel

func (s *Session) onDNSMessage(m pion.DataChannelMessage) {
	if !m.IsString {
		return
	}
	var reply DNSReply
	if err := json.Unmarshal(m.Data, &reply); err != nil {
		return
	}
	s.dnsMu.Lock()
	ch := s.dnsWait[reply.ID]
	delete(s.dnsWait, reply.ID)
	s.dnsMu.Unlock()
	if ch != nil {
		select {
		case ch <- reply:
		default:
		}
	}
}

// Resolve asks the server to resolve name for qtype (1 A, 28 AAAA, ...) over
// the dns channel. A non-empty DNSReply.Error is returned as an error along
// with the reply.
func (s *Session) Resolve(ctx context.Context, name string, qtype uint16) (DNSReply, error) {
	s.counters.dnsQueries.Add(1)
	reply, err := s.resolve(ctx, name, qtype)
	if err != nil {
		s.counters.dnsFailures.Add(1)
	}
	return reply, err
}

func (s *Session) resolve(ctx context.Context, name string, qtype uint16) (DNSReply, error) {
	if s.dns == nil {
		return DNSReply{}, errors.New("webrtc: dns channel not open")
	}
	id := s.dnsSeq.Add(1)
	ch := make(chan DNSReply, 1)
	s.dnsMu.Lock()
	s.dnsWait[id] = ch
	s.dnsMu.Unlock()
	defer func() {
		s.dnsMu.Lock()
		delete(s.dnsWait, id)
		s.dnsMu.Unlock()
	}()
	b, err := json.Marshal(DNSQuery{ID: id, Name: name, QType: qtype})
	if err != nil {
		return DNSReply{}, err
	}
	if err := s.dns.SendText(string(b)); err != nil {
		return DNSReply{}, err
	}
	select {
	case reply := <-ch:
		if reply.Error != "" {
			return reply, errors.New(reply.Error)
		}
		return reply, nil
	case <-ctx.Done():
		return DNSReply{}, ctx.Err()
	case <-s.done:
		return DNSReply{}, errors.New("webrtc: session closed")
	}
}

// ---------------------------------------------------------------------------
// Client side: s-N streams

// Stream is one client-side s-N stream. Read/Write carry the target
// connection's bytes; CloseWrite half-closes (TCP FIN); Close closes the whole
// stream; Reset aborts it.
type Stream struct {
	sess *Session
	ds   *dcStream
}

// Read reads bytes sent by the target.
func (st *Stream) Read(p []byte) (int, error) {
	n, err := st.ds.Read(p)
	if n > 0 && st.sess != nil {
		st.sess.counters.streamBytesDown.Add(uint64(n))
	}
	return n, err
}

// Write sends p to the target in streamChunk-sized frames, waiting while the
// server's receive window is full or pion's send buffer is above the high
// water mark.
func (st *Stream) Write(p []byte) (int, error) {
	n, err := st.ds.Write(p)
	if n > 0 && st.sess != nil {
		st.sess.counters.streamBytesUp.Add(uint64(n))
	}
	return n, err
}

// CloseWrite half-closes the stream: the target sees EOF on its read side
// while the target's remaining bytes still arrive here.
func (st *Stream) CloseWrite() error { return st.ds.CloseWrite() }

// Reset aborts the stream in both directions.
func (st *Stream) Reset() error { return st.ds.Reset() }

// Close closes the stream. If the write side is still open it is half-closed
// first, so a target that is still streaming can finish.
func (st *Stream) Close() error { return st.ds.Close() }

// OpenStream opens an s-N data channel and asks the server to dial target
// ("host:port"). It returns after the server replies open_ok.
func (s *Session) OpenStream(ctx context.Context, target string) (*Stream, error) {
	st, err := s.openStream(ctx, target)
	if err != nil {
		s.counters.streamsFailed.Add(1)
		return nil, err
	}
	s.counters.streamsOpened.Add(1)
	return st, nil
}

func (s *Session) openStream(ctx context.Context, target string) (*Stream, error) {
	if s.closed.Load() {
		return nil, errors.New("webrtc: session closed")
	}
	label := fmt.Sprintf("s-%d", s.streamSeq.Add(1))
	ordered := true
	dc, err := s.pc.CreateDataChannel(label, &pion.DataChannelInit{Ordered: &ordered})
	if err != nil {
		return nil, err
	}
	// One handler from the start: the open reply and every later data frame
	// go through the same dcStream in arrival order, so bytes that arrive
	// right after open_ok cannot overtake the handshake (review H5).
	ds := newDCStream(dc, streamWindow)
	replyCh := make(chan []byte, 1)
	ds.onText = func(b []byte) {
		select {
		case replyCh <- append([]byte(nil), b...):
		default:
		}
	}
	openCh := make(chan struct{}, 1)
	dc.OnOpen(func() {
		select {
		case openCh <- struct{}{}:
		default:
		}
	})
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	select {
	case <-openCh:
	case <-timer.C:
		_ = dc.Close()
		return nil, errors.New("webrtc: stream channel did not open in time")
	case <-ctx.Done():
		_ = dc.Close()
		return nil, ctx.Err()
	case <-s.done:
		_ = dc.Close()
		return nil, errors.New("webrtc: session closed")
	}
	b, err := json.Marshal(streamOpenRequest{Type: "open", Target: target})
	if err != nil {
		_ = dc.Close()
		return nil, err
	}
	if err := dc.SendText(string(b)); err != nil {
		_ = dc.Close()
		return nil, err
	}
	select {
	case raw := <-replyCh:
		var rep streamOpenReply
		if err := json.Unmarshal(raw, &rep); err != nil {
			_ = dc.Close()
			return nil, errors.New("webrtc: malformed stream reply")
		}
		if rep.Type != "open_ok" {
			_ = dc.Close()
			return nil, &StreamError{Code: rep.Code, Message: rep.Message}
		}
	case <-ds.closedCh:
		return nil, errors.New("webrtc: stream channel closed during open")
	case <-timer.C:
		_ = dc.Close()
		return nil, errors.New("webrtc: stream open timed out")
	case <-ctx.Done():
		_ = dc.Close()
		return nil, ctx.Err()
	case <-s.done:
		_ = dc.Close()
		return nil, errors.New("webrtc: session closed")
	}
	return &Stream{sess: s, ds: ds}, nil
}
