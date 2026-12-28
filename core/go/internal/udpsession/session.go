// Package udpsession provides a reliable, ordered byte stream over UDP using
// KCP, with a minimal record framing that carries half-close (FIN) signals so
// proxied TCP connections can close cleanly in both directions.
package udpsession

import (
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
)

const (
	// TagKCP prefixes every KCP packet on the wire.
	TagKCP byte = 'K'
	// TagRaw prefixes a bridged raw IPv4 packet for the datagram-style tunnel.
	TagRaw byte = 'R'
	// TagKeepalive is a single-byte datagram used to refresh NAT mappings.
	TagKeepalive byte = 0x00

	recordData byte = 0x01
	recordFin  byte = 0x02

	maxRecordSize = 8 * 1024
	maxQueuedSnd  = 256
)

// SendFunc transmits one KCP packet (without the transport tag) to the peer.
type SendFunc func(packet []byte) error

// Session is a net.Conn backed by a KCP session. Packets received from the
// network are handed to Deliver; outgoing packets are emitted through send.
type Session struct {
	kcp     *kcp.KCP
	send    SendFunc
	maxIdle time.Duration
	onClose func()

	in   chan []byte
	out  chan []byte
	read chan []byte
	done chan struct{}

	closeOnce sync.Once
	finOnce   sync.Once

	lastActivity atomic.Int64

	readMu        sync.Mutex
	pending       []byte
	readClosed    bool
	readDeadline  atomic.Int64
	writeDeadline atomic.Int64
	writeClosed   atomic.Bool
}

// New creates a KCP-backed session for conv and starts its event loop.
func New(conv uint32, send SendFunc, maxIdle time.Duration, onClose func()) *Session {
	s := &Session{
		send:    send,
		maxIdle: maxIdle,
		onClose: onClose,
		in:      make(chan []byte, 256),
		out:     make(chan []byte, 64),
		read:    make(chan []byte, 64),
		done:    make(chan struct{}),
	}
	s.kcp = kcp.NewKCP(conv, func(buf []byte, size int) {
		pkt := make([]byte, size)
		copy(pkt, buf[:size])
		_ = s.send(pkt)
	})
	// Fast, low-latency profile suitable for interactive proxied traffic.
	s.kcp.NoDelay(1, 10, 2, 1)
	_ = s.kcp.WndSize(128, 128)
	_ = s.kcp.SetMtu(1200)
	s.lastActivity.Store(time.Now().UnixNano())
	go s.run()
	return s
}

// Deliver feeds one KCP packet received from the peer into the session. It
// never blocks the network read loop; a full queue drops the packet and KCP
// retransmits it.
func (s *Session) Deliver(packet []byte) {
	cp := append([]byte(nil), packet...)
	select {
	case s.in <- cp:
	case <-s.done:
	default:
	}
}

// Close closes the session and releases the underlying transport.
func (s *Session) Close() error {
	s.finish()
	return nil
}

// CloseWrite signals end-of-stream to the peer while keeping the read side
// open so the peer's remaining data can still arrive.
func (s *Session) CloseWrite() error {
	if s.writeClosed.Load() {
		return nil
	}
	s.finOnce.Do(func() {
		s.writeClosed.Store(true)
		_ = s.sendRecord([]byte{recordFin}, 0)
	})
	return nil
}

func (s *Session) finish() {
	s.closeOnce.Do(func() {
		close(s.done)
		if s.onClose != nil {
			s.onClose()
		}
	})
}

func (s *Session) touch() {
	s.lastActivity.Store(time.Now().UnixNano())
}

func (s *Session) processRecord(rec []byte) {
	if len(rec) < 1 {
		return
	}
	switch rec[0] {
	case recordData:
		if len(rec) > 1 {
			data := append([]byte(nil), rec[1:]...)
			select {
			case s.read <- data:
			case <-s.done:
			}
		}
	case recordFin:
		select {
		case s.read <- nil:
		case <-s.done:
		}
	}
}

func (s *Session) run() {
	defer s.finish()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	var queue [][]byte
	lastIdleCheck := time.Now()

	for {
		select {
		case pkt := <-s.in:
			s.kcp.Input(pkt, true, true)
			s.touch()
		case rec := <-s.out:
			queue = append(queue, rec)
		case <-ticker.C:
			for len(queue) > 0 && s.kcp.WaitSnd() < maxQueuedSnd {
				if n := s.kcp.Send(queue[0]); n >= 0 {
					queue = queue[1:]
					s.touch()
				} else {
					break
				}
			}
			s.kcp.Update()
			for {
				size := s.kcp.PeekSize()
				if size < 0 {
					break
				}
				buf := make([]byte, size)
				n := s.kcp.Recv(buf)
				if n < 0 {
					break
				}
				s.processRecord(buf[:n])
				s.touch()
			}
			if s.maxIdle > 0 && time.Since(lastIdleCheck) >= time.Second {
				lastIdleCheck = time.Now()
				if time.Since(time.Unix(0, s.lastActivity.Load())) > s.maxIdle {
					return
				}
			}
		case <-s.done:
			// Give queued records (such as a FIN or an error reply) a short
			// window to flush before the session is torn down.
			deadline := time.Now().Add(150 * time.Millisecond)
			for time.Now().Before(deadline) {
				for {
					select {
					case rec := <-s.out:
						queue = append(queue, rec)
					default:
						goto flush
					}
				}
			flush:
				for len(queue) > 0 && s.kcp.WaitSnd() < maxQueuedSnd {
					if n := s.kcp.Send(queue[0]); n < 0 {
						break
					}
					queue = queue[1:]
				}
				s.kcp.Update()
				time.Sleep(10 * time.Millisecond)
			}
			return
		}
	}
}

func (s *Session) sendRecord(rec []byte, deadline int64) error {
	select {
	case <-s.done:
		return io.ErrClosedPipe
	default:
	}
	if deadline == 0 {
		select {
		case s.out <- rec:
			return nil
		case <-s.done:
			return io.ErrClosedPipe
		}
	}
	remain := time.Until(time.Unix(0, deadline))
	if remain <= 0 {
		return os.ErrDeadlineExceeded
	}
	timer := time.NewTimer(remain)
	defer timer.Stop()
	select {
	case s.out <- rec:
		return nil
	case <-s.done:
		return io.ErrClosedPipe
	case <-timer.C:
		return os.ErrDeadlineExceeded
	}
}

func (s *Session) Write(p []byte) (int, error) {
	if s.writeClosed.Load() {
		return 0, io.ErrClosedPipe
	}
	total := 0
	deadline := s.writeDeadline.Load()
	for len(p) > 0 {
		n := len(p)
		if n > maxRecordSize {
			n = maxRecordSize
		}
		rec := make([]byte, 1+n)
		rec[0] = recordData
		copy(rec[1:], p[:n])
		if err := s.sendRecord(rec, deadline); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (s *Session) Read(p []byte) (int, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if len(s.pending) > 0 {
		n := copy(p, s.pending)
		s.pending = s.pending[n:]
		return n, nil
	}
	if s.readClosed {
		return 0, io.EOF
	}
	var timer *time.Timer
	var timeout <-chan time.Time
	if deadline := s.readDeadline.Load(); deadline > 0 {
		remain := time.Until(time.Unix(0, deadline))
		if remain <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		timer = time.NewTimer(remain)
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case chunk, ok := <-s.read:
		if !ok || chunk == nil {
			s.readClosed = true
			return 0, io.EOF
		}
		n := copy(p, chunk)
		if n < len(chunk) {
			s.pending = chunk[n:]
		}
		return n, nil
	case <-s.done:
		return 0, io.EOF
	case <-timeout:
		return 0, os.ErrDeadlineExceeded
	}
}

func (s *Session) SetDeadline(t time.Time) error {
	if err := s.SetReadDeadline(t); err != nil {
		return err
	}
	return s.SetWriteDeadline(t)
}

func (s *Session) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		s.readDeadline.Store(0)
	} else {
		s.readDeadline.Store(t.UnixNano())
	}
	return nil
}

func (s *Session) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		s.writeDeadline.Store(0)
	} else {
		s.writeDeadline.Store(t.UnixNano())
	}
	return nil
}

type sessionAddr struct{}

func (sessionAddr) Network() string { return "udp" }
func (sessionAddr) String() string  { return "upn-udp-session" }

func (s *Session) LocalAddr() net.Addr  { return sessionAddr{} }
func (s *Session) RemoteAddr() net.Addr { return sessionAddr{} }

var _ net.Conn = (*Session)(nil)
