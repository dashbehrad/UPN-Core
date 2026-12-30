package webrtc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	pion "github.com/pion/webrtc/v4"
)

// Stream framing on an s-N channel. Every SCTP user message is already
// framed, so a stream frame is one message: a one-byte type followed by data.
// (The plan's draft had a 1-byte type + 2-byte length prefix; the length is
// redundant on SCTP and was dropped — see plan §15.)
const (
	frameData  = 0x01
	frameClose = 0x02
	frameReset = 0x03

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
// message handler is registered synchronously here, before the goroutine that
// serves the stream runs, so the open request cannot arrive before anyone is
// listening for it.
func (s *ServerSession) onStreamChannel(dc *pion.DataChannel) {
	msgs := make(chan pion.DataChannelMessage, 64)
	closedCh := make(chan struct{})
	var closeOnce sync.Once
	dc.OnClose(func() { closeOnce.Do(func() { close(closedCh) }) })
	dc.OnMessage(func(m pion.DataChannelMessage) {
		select {
		case msgs <- m:
		case <-closedCh:
		}
	})
	select {
	case s.streamSem <- struct{}{}:
	default:
		s.counters.streamsFailed.Add(1)
		_ = dc.Close()
		return
	}
	go func() {
		defer func() { <-s.streamSem }()
		s.serveStream(dc, msgs, closedCh)
	}()
}

func (s *ServerSession) serveStream(dc *pion.DataChannel, msgs chan pion.DataChannelMessage, closedCh chan struct{}) {
	sendReply := func(r streamOpenReply) bool {
		b, err := json.Marshal(r)
		if err != nil {
			return false
		}
		return dc.SendText(string(b)) == nil
	}

	var first pion.DataChannelMessage
	select {
	case first = <-msgs:
	case <-closedCh:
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
	if !first.IsString {
		s.counters.streamsFailed.Add(1)
		sendReply(streamOpenReply{Type: "error", Code: "bad_request", Message: "open request must be a text message"})
		_ = dc.Close()
		return
	}
	var req streamOpenRequest
	if err := json.Unmarshal(first.Data, &req); err != nil || req.Type != "open" {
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

	// pump: conn -> dc
	pumpDone := make(chan byte, 1)
	go func() {
		buf := make([]byte, streamChunk)
		for {
			n, rerr := conn.Read(buf)
			if n > 0 {
				frame := make([]byte, 1+n)
				frame[0] = frameData
				copy(frame[1:], buf[:n])
				if err := dc.Send(frame); err != nil {
					pumpDone <- frameReset
					return
				}
				s.counters.streamBytesDown.Add(uint64(n))
			}
			if rerr != nil {
				if rerr == io.EOF {
					_ = dc.Send([]byte{frameClose})
					pumpDone <- frameClose
				} else {
					_ = dc.Send([]byte{frameReset})
					pumpDone <- frameReset
				}
				return
			}
		}
	}()

	idle := time.NewTimer(relayIdleTimeout)
	defer idle.Stop()
	pumpFinished := false
	remoteClosed := false
	for !(pumpFinished && remoteClosed) {
		select {
		case m := <-msgs:
			if !idle.Stop() {
				select {
				case <-idle.C:
				default:
				}
			}
			idle.Reset(relayIdleTimeout)
			if m.IsString || len(m.Data) == 0 {
				continue
			}
			f := m.Data
			switch f[0] {
			case frameData:
				if _, err := conn.Write(f[1:]); err != nil {
					_ = conn.Close()
					_ = dc.Close()
					return
				}
				s.counters.streamBytesUp.Add(uint64(len(f) - 1))
			case frameClose:
				if cw, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				} else {
					_ = conn.Close()
				}
				remoteClosed = true
			case frameReset:
				_ = conn.Close()
				_ = dc.Close()
				return
			}
		case final := <-pumpDone:
			pumpFinished = true
			if final == frameReset {
				_ = conn.Close()
				_ = dc.Close()
				return
			}
		case <-closedCh:
			_ = conn.Close()
			return
		case <-idle.C:
			_ = conn.Close()
			_ = dc.Close()
			return
		}
	}
	_ = conn.Close()
	_ = dc.Close()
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
	dc   *pion.DataChannel
	sess *Session

	mu        sync.Mutex
	buf       []byte
	remoteEOF bool
	remoteErr error
	localDone bool
	writeDone bool
	wake      chan struct{}
	closedCh  chan struct{}
	closeOnce sync.Once
}

func (st *Stream) notify() {
	select {
	case st.wake <- struct{}{}:
	default:
	}
}

func (st *Stream) onMessage(m pion.DataChannelMessage) {
	if m.IsString {
		return
	}
	if len(m.Data) == 0 {
		return
	}
	f := m.Data
	st.mu.Lock()
	switch f[0] {
	case frameData:
		st.buf = append(st.buf, f[1:]...)
	case frameClose:
		st.remoteEOF = true
	case frameReset:
		st.remoteErr = errors.New("webrtc: stream reset by peer")
	}
	st.mu.Unlock()
	st.notify()
}

func (st *Stream) onClose() {
	st.mu.Lock()
	if !st.remoteEOF && st.remoteErr == nil {
		st.remoteEOF = true
	}
	st.mu.Unlock()
	st.closeOnce.Do(func() { close(st.closedCh) })
	st.notify()
}

// Read reads bytes sent by the target.
func (st *Stream) Read(p []byte) (int, error) {
	for {
		st.mu.Lock()
		if len(st.buf) > 0 {
			n := copy(p, st.buf)
			st.buf = st.buf[n:]
			st.mu.Unlock()
			if st.sess != nil {
				st.sess.counters.streamBytesDown.Add(uint64(n))
			}
			return n, nil
		}
		if st.remoteErr != nil {
			err := st.remoteErr
			st.mu.Unlock()
			return 0, err
		}
		if st.remoteEOF {
			st.mu.Unlock()
			return 0, io.EOF
		}
		st.mu.Unlock()
		<-st.wake
	}
}

// Write sends p to the target in streamChunk-sized frames.
func (st *Stream) Write(p []byte) (int, error) {
	st.mu.Lock()
	if st.localDone || st.writeDone {
		st.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	st.mu.Unlock()
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > streamChunk {
			n = streamChunk
		}
		frame := make([]byte, 1+n)
		frame[0] = frameData
		copy(frame[1:], p[:n])
		if err := st.dc.Send(frame); err != nil {
			if st.sess != nil && written > 0 {
				st.sess.counters.streamBytesUp.Add(uint64(written))
			}
			return written, err
		}
		written += n
		p = p[n:]
	}
	if st.sess != nil && written > 0 {
		st.sess.counters.streamBytesUp.Add(uint64(written))
	}
	return written, nil
}

// CloseWrite half-closes the stream: the target sees EOF on its read side
// while the target's remaining bytes still arrive here.
func (st *Stream) CloseWrite() error {
	st.mu.Lock()
	if st.writeDone || st.localDone {
		st.mu.Unlock()
		return nil
	}
	st.writeDone = true
	st.mu.Unlock()
	return st.dc.Send([]byte{frameClose})
}

// Reset aborts the stream in both directions.
func (st *Stream) Reset() error {
	st.mu.Lock()
	st.localDone = true
	st.mu.Unlock()
	_ = st.dc.Send([]byte{frameReset})
	return st.dc.Close()
}

// Close closes the stream. If the write side is still open it is half-closed
// first, so a target that is still streaming can finish.
func (st *Stream) Close() error {
	st.mu.Lock()
	already := st.localDone
	st.localDone = true
	needClose := !st.writeDone && !already
	st.writeDone = true
	st.mu.Unlock()
	if needClose {
		_ = st.dc.Send([]byte{frameClose})
	}
	return st.dc.Close()
}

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
	st := &Stream{
		dc:       dc,
		sess:     s,
		wake:     make(chan struct{}, 1),
		closedCh: make(chan struct{}),
	}
	openCh := make(chan struct{}, 1)
	replyCh := make(chan pion.DataChannelMessage, 8)
	dc.OnOpen(func() {
		select {
		case openCh <- struct{}{}:
		default:
		}
	})
	var streaming atomic.Bool
	dc.OnClose(st.onClose)
	dc.OnMessage(func(m pion.DataChannelMessage) {
		if streaming.Load() {
			st.onMessage(m)
			return
		}
		select {
		case replyCh <- m:
		default:
			st.onMessage(m)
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
	case m := <-replyCh:
		if !m.IsString {
			_ = dc.Close()
			return nil, errors.New("webrtc: unexpected stream reply")
		}
		var rep streamOpenReply
		if err := json.Unmarshal(m.Data, &rep); err != nil {
			_ = dc.Close()
			return nil, errors.New("webrtc: malformed stream reply")
		}
		if rep.Type != "open_ok" {
			_ = dc.Close()
			return nil, &StreamError{Code: rep.Code, Message: rep.Message}
		}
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
	// From here on every message is stream traffic. The handler reads
	// streaming before replyCh is drained, so nothing can fall between the two.
	streaming.Store(true)
	for {
		select {
		case m := <-replyCh:
			st.onMessage(m)
			continue
		default:
		}
		break
	}
	return st, nil
}
