// Package netem is a userspace UDP impairment proxy for lab measurements of
// the WebRTC transport. It emulates, for one UDP flow, what
//
// tc qdisc add dev lo root netem delay X loss Y%
//
// does to every datagram on a link: each datagram is delayed by Delay and
// dropped with probability Loss, independently in each direction. It exists
// because a build host may have no tc netem qdisc (the M6 sandbox kernel is
// built without CONFIG_NET_SCH_NETEM and has no loadable modules); the
// commands to reproduce the same matrix with real netem are in
// docs/PERFORMANCE_BASELINE.md §7.
//
// Topology: the client dials Listen; the proxy forwards to Target from its own
// ephemeral socket. The server therefore learns the proxy's address as the
// client's peer-reflexive ICE candidate and sends every reply back through the
// proxy, so both directions of the flow are impaired. One client at a time.
package netem

import (
	"container/heap"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Config describes one impairment proxy.
type Config struct {
	// Listen is the UDP4 address the client sends to ("127.0.0.1:0" picks a
	// free port).
	Listen string
	// Target is the real server's UDP4 address.
	Target string
	// Loss is the drop probability per datagram per direction (0..1).
	Loss float64
	// Delay is the one-way delay added to every datagram in each direction,
	// so the round-trip time grows by 2*Delay.
	Delay time.Duration
	// Seed seeds the loss PRNG (0 means a fixed default seed, so a run is
	// repeatable).
	Seed int64
}

// Stats are the proxy's counters.
type Stats struct {
	Up            uint64 `json:"up"`           // datagrams received from the client
	Down          uint64 `json:"down"`         // datagrams received from the server
	DroppedUp     uint64 `json:"dropped_up"`   // client->server datagrams dropped
	DroppedDown   uint64 `json:"dropped_down"` // server->client datagrams dropped
	FrozenUp      uint64 `json:"frozen_up"`    // client->server datagrams dropped while frozen
	FrozenDown    uint64 `json:"frozen_down"`  // server->client datagrams dropped while frozen
	DeliveredUp   uint64 `json:"delivered_up"`
	DeliveredDown uint64 `json:"delivered_down"`
}

// Proxy is a running impairment proxy.
type Proxy struct {
	cfg        Config
	clientConn *net.UDPConn
	serverConn *net.UDPConn
	target     *net.UDPAddr
	queue      chan item

	mu         sync.Mutex
	clientAddr *net.UDPAddr
	rng        *rand.Rand
	closed     bool

	frozen atomic.Bool

	up, down      atomic.Uint64
	droppedUp     atomic.Uint64
	droppedDown   atomic.Uint64
	frozenUp      atomic.Uint64
	frozenDown    atomic.Uint64
	deliveredUp   atomic.Uint64
	deliveredDown atomic.Uint64

	closeOnce sync.Once
	done      chan struct{}
	wg        sync.WaitGroup
}

type item struct {
	due  time.Time
	conn *net.UDPConn
	to   *net.UDPAddr
	data []byte
}

// Start binds the proxy's sockets and starts forwarding.
func Start(cfg Config) (*Proxy, error) {
	if cfg.Loss < 0 || cfg.Loss >= 1 {
		return nil, fmt.Errorf("netem: loss %v out of range [0,1)", cfg.Loss)
	}
	if cfg.Delay < 0 {
		return nil, fmt.Errorf("netem: negative delay %v", cfg.Delay)
	}
	if cfg.Seed == 0 {
		cfg.Seed = 1
	}
	laddr, err := net.ResolveUDPAddr("udp4", cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("netem: resolve listen: %w", err)
	}
	taddr, err := net.ResolveUDPAddr("udp4", cfg.Target)
	if err != nil {
		return nil, fmt.Errorf("netem: resolve target: %w", err)
	}
	cc, err := net.ListenUDP("udp4", laddr)
	if err != nil {
		return nil, fmt.Errorf("netem: listen %s: %w", cfg.Listen, err)
	}
	sc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		_ = cc.Close()
		return nil, fmt.Errorf("netem: server socket: %w", err)
	}
	_ = cc.SetReadBuffer(4 << 20)
	_ = cc.SetWriteBuffer(4 << 20)
	_ = sc.SetReadBuffer(4 << 20)
	_ = sc.SetWriteBuffer(4 << 20)
	p := &Proxy{
		cfg:        cfg,
		clientConn: cc,
		serverConn: sc,
		target:     taddr,
		queue:      make(chan item, 8192),
		rng:        rand.New(rand.NewSource(cfg.Seed)),
		done:       make(chan struct{}),
	}
	p.wg.Add(3)
	go p.readClient()
	go p.readServer()
	go p.deliver()
	return p, nil
}

// Addr is the client-facing address ("ip:port") the client dials.
func (p *Proxy) Addr() string { return p.clientConn.LocalAddr().String() }

// Port is the client-facing UDP port.
func (p *Proxy) Port() int { return p.clientConn.LocalAddr().(*net.UDPAddr).Port }

// Stats returns the counters.
func (p *Proxy) Stats() Stats {
	return Stats{
		Up:            p.up.Load(),
		Down:          p.down.Load(),
		DroppedUp:     p.droppedUp.Load(),
		DroppedDown:   p.droppedDown.Load(),
		FrozenUp:      p.frozenUp.Load(),
		FrozenDown:    p.frozenDown.Load(),
		DeliveredUp:   p.deliveredUp.Load(),
		DeliveredDown: p.deliveredDown.Load(),
	}
}

// SetFrozen emulates a link that goes away: while frozen, every datagram in
// both directions is dropped (counted separately from loss). Unfreezing lets
// traffic flow again, which is how the stall tests model a network that
// disappears and comes back.
func (p *Proxy) SetFrozen(frozen bool) { p.frozen.Store(frozen) }

// drop returns true when this datagram is lost.
func (p *Proxy) drop() bool {
	if p.cfg.Loss <= 0 {
		return false
	}
	p.mu.Lock()
	v := p.rng.Float64()
	p.mu.Unlock()
	return v < p.cfg.Loss
}

func (p *Proxy) enqueue(conn *net.UDPConn, to *net.UDPAddr, data []byte) {
	due := time.Now().Add(p.cfg.Delay)
	if p.cfg.Delay == 0 {
		// Fast path: no delay, write directly.
		if _, err := conn.WriteToUDP(data, to); err == nil {
			return
		}
		return
	}
	select {
	case p.queue <- item{due: due, conn: conn, to: to, data: data}:
	case <-p.done:
	}
}

func (p *Proxy) readClient() {
	defer p.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, from, err := p.clientConn.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-p.done:
				return
			default:
				continue
			}
		}
		p.up.Add(1)
		p.mu.Lock()
		if p.clientAddr == nil || !p.clientAddr.IP.Equal(from.IP) || p.clientAddr.Port != from.Port {
			p.clientAddr = from
		}
		p.mu.Unlock()
		if p.frozen.Load() {
			p.frozenUp.Add(1)
			continue
		}
		if p.drop() {
			p.droppedUp.Add(1)
			continue
		}
		p.deliveredUp.Add(1)
		pkt := append([]byte(nil), buf[:n]...)
		p.enqueue(p.serverConn, p.target, pkt)
	}
}

func (p *Proxy) readServer() {
	defer p.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, _, err := p.serverConn.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-p.done:
				return
			default:
				continue
			}
		}
		p.down.Add(1)
		p.mu.Lock()
		to := p.clientAddr
		p.mu.Unlock()
		if to == nil {
			continue
		}
		if p.frozen.Load() {
			p.frozenDown.Add(1)
			continue
		}
		if p.drop() {
			p.droppedDown.Add(1)
			continue
		}
		p.deliveredDown.Add(1)
		pkt := append([]byte(nil), buf[:n]...)
		p.enqueue(p.clientConn, to, pkt)
	}
}

// deliver writes queued datagrams in due-time order.
func (p *Proxy) deliver() {
	defer p.wg.Done()
	h := &itemHeap{}
	heap.Init(h)
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	for {
		var next <-chan time.Time
		if h.Len() > 0 {
			d := time.Until((*h)[0].due)
			if d < 0 {
				d = 0
			}
			timer.Reset(d)
			next = timer.C
		}
		select {
		case <-p.done:
			timer.Stop()
			return
		case it := <-p.queue:
			heap.Push(h, it)
		case <-next:
			now := time.Now()
			for h.Len() > 0 && !(*h)[0].due.After(now) {
				it := heap.Pop(h).(item)
				_, _ = it.conn.WriteToUDP(it.data, it.to)
			}
		}
	}
}

// Close stops the proxy and closes its sockets.
func (p *Proxy) Close() error {
	p.closeOnce.Do(func() {
		close(p.done)
		_ = p.clientConn.Close()
		_ = p.serverConn.Close()
	})
	p.wg.Wait()
	return nil
}

type itemHeap []item

func (h itemHeap) Len() int            { return len(h) }
func (h itemHeap) Less(i, j int) bool  { return h[i].due.Before(h[j].due) }
func (h itemHeap) Swap(i, j int)       { h[i], h[j] = h[j], h[i] }
func (h *itemHeap) Push(x interface{}) { *h = append(*h, x.(item)) }
func (h *itemHeap) Pop() interface{} {
	old := *h
	n := len(old)
	it := old[n-1]
	*h = old[:n-1]
	return it
}
