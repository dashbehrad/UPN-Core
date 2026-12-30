package webrtc

import (
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"time"

	pion "github.com/pion/webrtc/v4"
)

// Stream framing on an s-N channel. Every SCTP user message is already
// framed, so a stream frame is one message: a one-byte type followed by data.
// (The plan's draft had a 1-byte type + 2-byte length prefix; the length is
// redundant on SCTP and was dropped — see plan §15.)
//
// frameCredit carries a 4-byte big-endian byte count: the receiver has read
// that many bytes and the sender may send that many more. Review H6.
const (
	frameData   = 0x01
	frameClose  = 0x02
	frameReset  = 0x03
	frameCredit = 0x04
)

const (
	// streamWindow is the per-stream receive window: a sender may have at
	// most this many unacknowledged bytes in flight. 256 KiB is ~200 ms at
	// 10 Mbit/s and bounds each direction of every stream to that much
	// memory (review H6).
	streamWindow = 256 << 10
	// streamSendHighWater pauses a writer while pion still has this much
	// queued for SCTP, so the library's send queue stays small too.
	streamSendHighWater = 256 << 10
	// creditBatch is the minimum number of consumed bytes before a credit
	// frame is sent (a quarter of the window), so credit does not cost one
	// small message per read.
	creditBatch = streamWindow / 4
	// streamSendPoll bounds how long a writer sleeps between checks when it
	// is waiting for pion's buffer to drain, and streamCreditRetry how long
	// a reader waits before retrying a credit frame that could not be sent.
	streamSendPoll    = 2 * time.Millisecond
	streamCreditRetry = 50 * time.Millisecond
)

// errStreamReset is returned by Read when the peer reset the stream or
// overran the receive window.
var errStreamReset = errors.New("webrtc: stream reset by peer")

// dcStream is the framed byte stream carried by one s-N data channel. Both
// ends use it, including the open handshake: the pion message callback is
// installed once, before the channel can carry anything, and every binary
// frame goes through it into one bounded buffer. The callback never blocks
// (a full buffer tears the stream down), so a stalled stream can no longer
// stall the SCTP read loop of the whole session (review H8) and frames cannot
// overtake each other at the handshake boundary (review H5).
type dcStream struct {
	dc *pion.DataChannel

	// onText receives text messages (the open request on the server, the
	// open reply on the client). It is called from the pion read callback
	// and must not block.
	onText func([]byte)

	mu            sync.Mutex
	buf           []byte
	recvWindow    int
	creditPending int
	remoteClosed  bool
	remoteReset   bool
	localClosed   bool
	localReset    bool
	chanClosed    bool
	sendCredit    int64

	closedCh  chan struct{}
	closeOnce sync.Once
	wake      chan struct{}
}

// newDCStream wraps dc and installs its message and close handlers. It must
// be called before the data channel can receive anything.
func newDCStream(dc *pion.DataChannel, window int) *dcStream {
	d := &dcStream{
		dc:         dc,
		recvWindow: window,
		sendCredit: int64(window),
		closedCh:   make(chan struct{}),
		wake:       make(chan struct{}, 1),
	}
	dc.OnMessage(d.onMessage)
	dc.OnClose(d.onClose)
	return d
}

func (d *dcStream) signal() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

func (d *dcStream) onMessage(m pion.DataChannelMessage) {
	if m.IsString {
		if d.onText != nil {
			d.onText(m.Data)
		}
		return
	}
	if len(m.Data) == 0 {
		return
	}
	f := m.Data
	switch f[0] {
	case frameData:
		d.mu.Lock()
		if d.remoteClosed || d.remoteReset || d.localReset || d.chanClosed {
			d.mu.Unlock()
			return
		}
		if len(d.buf)+len(f)-1 > d.recvWindow {
			// The peer sent past the window it was given. Tear the stream
			// down rather than grow the buffer.
			d.mu.Unlock()
			d.fail()
			return
		}
		d.buf = append(d.buf, f[1:]...)
		d.mu.Unlock()
		d.signal()
	case frameClose:
		d.mu.Lock()
		d.remoteClosed = true
		d.mu.Unlock()
		d.signal()
	case frameReset:
		d.mu.Lock()
		d.remoteReset = true
		d.mu.Unlock()
		d.signal()
	case frameCredit:
		if len(f) < 5 {
			return
		}
		n := int64(binary.BigEndian.Uint32(f[1:5]))
		d.mu.Lock()
		d.sendCredit += n
		d.mu.Unlock()
		d.signal()
	}
}

// peerGone reports whether the data channel closed without a frameClose.
func (d *dcStream) peerGone() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.chanClosed && !d.remoteClosed
}

func (d *dcStream) onClose() {
	d.mu.Lock()
	d.chanClosed = true
	d.mu.Unlock()
	d.closeOnce.Do(func() { close(d.closedCh) })
	d.signal()
}

// fail marks the stream broken, tells the peer and closes the channel.
func (d *dcStream) fail() {
	d.mu.Lock()
	d.remoteReset = true
	d.mu.Unlock()
	d.signal()
	_ = d.dc.Send([]byte{frameReset})
	_ = d.dc.Close()
}

func (d *dcStream) grantCredit(n int) bool {
	var b [5]byte
	b[0] = frameCredit
	binary.BigEndian.PutUint32(b[1:], uint32(n))
	return d.dc.Send(b[:]) == nil
}

// Read returns bytes sent by the peer. It grants credit back to the sender as
// the buffer drains.
func (d *dcStream) Read(p []byte) (int, error) {
	for {
		d.mu.Lock()
		if len(d.buf) > 0 {
			n := copy(p, d.buf)
			d.buf = d.buf[n:]
			if len(d.buf) == 0 {
				d.buf = nil
			}
			d.creditPending += n
			grant := 0
			if d.creditPending >= creditBatch || len(d.buf) == 0 {
				grant = d.creditPending
				d.creditPending = 0
			}
			d.mu.Unlock()
			if grant > 0 && !d.grantCredit(grant) {
				d.mu.Lock()
				d.creditPending += grant
				d.mu.Unlock()
			}
			return n, nil
		}
		if d.remoteReset {
			d.mu.Unlock()
			return 0, errStreamReset
		}
		if d.localReset {
			d.mu.Unlock()
			return 0, io.ErrClosedPipe
		}
		if d.remoteClosed || d.chanClosed {
			d.mu.Unlock()
			return 0, io.EOF
		}
		pending := d.creditPending
		d.creditPending = 0
		d.mu.Unlock()
		if pending > 0 && !d.grantCredit(pending) {
			d.mu.Lock()
			d.creditPending += pending
			d.mu.Unlock()
		}
		timer := time.NewTimer(streamCreditRetry)
		select {
		case <-d.wake:
		case <-d.closedCh:
		case <-timer.C:
		}
		timer.Stop()
	}
}

// Write sends p to the peer in streamChunk-sized frames. It blocks while the
// peer's window is exhausted or pion's send buffer is above the high-water
// mark, so a fast producer cannot grow memory without bound (review H6).
func (d *dcStream) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		var n int
		for {
			d.mu.Lock()
			if d.localClosed || d.localReset || d.remoteReset || d.chanClosed {
				d.mu.Unlock()
				return written, io.ErrClosedPipe
			}
			cred := d.sendCredit
			d.mu.Unlock()
			if cred <= 0 || d.dc.BufferedAmount() > streamSendHighWater {
				timer := time.NewTimer(streamSendPoll)
				select {
				case <-d.wake:
				case <-timer.C:
				}
				timer.Stop()
				continue
			}
			if cred > streamChunk {
				cred = streamChunk
			}
			if int64(len(p)) < cred {
				cred = int64(len(p))
			}
			d.mu.Lock()
			// Re-check under the lock: CloseWrite/Reset may have run while
			// the buffer was draining.
			if d.localClosed || d.localReset || d.remoteReset || d.chanClosed {
				d.mu.Unlock()
				return written, io.ErrClosedPipe
			}
			if d.sendCredit < cred {
				cred = d.sendCredit
			}
			if cred <= 0 {
				d.mu.Unlock()
				continue
			}
			d.sendCredit -= cred
			d.mu.Unlock()
			n = int(cred)
			break
		}
		frame := make([]byte, 1+n)
		frame[0] = frameData
		copy(frame[1:], p[:n])
		if err := d.dc.Send(frame); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

// CloseWrite half-closes the stream: the peer sees EOF on its read side while
// its remaining bytes still arrive here.
func (d *dcStream) CloseWrite() error {
	d.mu.Lock()
	if d.localClosed || d.localReset {
		d.mu.Unlock()
		return nil
	}
	d.localClosed = true
	d.mu.Unlock()
	d.signal()
	return d.dc.Send([]byte{frameClose})
}

// Reset aborts the stream in both directions.
func (d *dcStream) Reset() error {
	d.mu.Lock()
	d.localReset = true
	d.mu.Unlock()
	d.signal()
	_ = d.dc.Send([]byte{frameReset})
	return d.dc.Close()
}

// Close half-closes the write side if it is still open and closes the data
// channel.
func (d *dcStream) Close() error {
	_ = d.CloseWrite()
	return d.dc.Close()
}

// errClosedByStream reports whether err is the stream-level closed-pipe error.
func errClosedByStream(err error) bool {
	return errors.Is(err, io.ErrClosedPipe) || errors.Is(err, errStreamReset) || errors.Is(err, io.EOF)
}
