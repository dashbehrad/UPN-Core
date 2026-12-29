package controller

import (
	"errors"
	"io"
	"log"
	"os"
	"sync"
	"time"

	"github.com/upn-network/upn/core/go/internal/transportiface"
	"github.com/upn-network/upn/core/go/tunnel"
)

// tunPump moves raw IPv4 packets between a tunnel.Device (the OS TUN adapter)
// and the tun packet channel of the controller's current WebRTC session
// (plan §9.2).
//
// The device is created once per connect and stays up across session
// reconnects: on reconnect the controller swaps the session with SetSession,
// so the OS adapter, its routes and DNS never flap. While there is no session
// (Reconnecting) packets read from the device are dropped, which is what a
// TUN adapter does when the tunnel is down; the packets themselves are
// unreliable and unordered end to end.
type tunPump struct {
	dev tunnel.Device

	mu      sync.Mutex
	sess    transportiface.Session
	tun     transportiface.PacketChannel
	closed  bool
	readEnd chan struct{} // closed when readLoop has returned

	pool sync.Pool
}

func newTunPump(dev tunnel.Device) *tunPump {
	p := &tunPump{
		dev:     dev,
		readEnd: make(chan struct{}),
	}
	p.pool.New = func() any {
		b := make([]byte, 65535)
		return &b
	}
	return p
}

// Start launches the device -> session read loop.
func (p *tunPump) Start() { go p.readLoop() }

// SetSession attaches the pump to sess (the tun channel of that session), or
// detaches it when sess is nil. The receive callback of the session writes
// every packet straight into the TUN adapter, but only while that session is
// still the current one.
func (p *tunPump) SetSession(sess transportiface.Session) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	old := p.sess
	p.sess = sess
	if sess != nil {
		p.tun = sess.Tun()
	} else {
		p.tun = nil
	}
	p.mu.Unlock()

	if sess != nil {
		// Install the receive callback before the send side is used, so no
		// packet answered during the swap is missed.
		sess.Tun().OnPacket(p.receiver(sess))
	}
	if old != nil && old != sess {
		// Late packets of a replaced session must not reach the adapter.
		old.Tun().OnPacket(func([]byte) {})
	}
}

func (p *tunPump) receiver(sess transportiface.Session) func([]byte) {
	return func(pkt []byte) {
		p.mu.Lock()
		current := p.sess
		closed := p.closed
		p.mu.Unlock()
		if closed || current != sess || len(pkt) == 0 {
			return
		}
		if _, err := p.dev.Write(pkt); err != nil {
			// The device is being torn down; nothing useful to do per packet.
			return
		}
	}
}

func (p *tunPump) readLoop() {
	defer close(p.readEnd)
	for {
		bp := p.pool.Get().(*[]byte)
		buf := *bp
		n, err := p.dev.Read(buf)
		if err != nil {
			p.pool.Put(bp)
			p.mu.Lock()
			closed := p.closed
			p.mu.Unlock()
			if closed || errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed) {
				return
			}
			// Transient read error: keep the adapter, but do not spin.
			log.Printf("upn: TUN read: %v", err)
			time.Sleep(20 * time.Millisecond)
			continue
		}
		if n <= 0 {
			p.pool.Put(bp)
			continue
		}
		p.mu.Lock()
		tun := p.tun
		p.mu.Unlock()
		if tun == nil {
			// No session (reconnecting): drop, like a down interface.
			p.pool.Put(bp)
			continue
		}
		// pion's SCTP stream copies the payload before Send returns, so the
		// pooled buffer can be reused right away. Send itself drops the
		// packet when the channel is above its backpressure mark.
		_ = tun.Send(buf[:n])
		p.pool.Put(bp)
	}
}

// Close detaches the session, closes the device and waits for the read loop
// to finish. It is safe to call more than once.
func (p *tunPump) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		<-p.readEnd
		return
	}
	p.closed = true
	p.sess = nil
	p.tun = nil
	p.mu.Unlock()
	// Closing the device unblocks Read in the netpoller.
	_ = p.dev.Close()
	<-p.readEnd
}

// Session returns the session the pump currently forwards to (tests).
func (p *tunPump) Session() transportiface.Session {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sess
}
