package transport

import (
	"context"
	"net"
	"sync"
	"time"
)

// warmPool keeps one pre-connected (tuned) socket to the server endpoint so
// new proxied connections skip the TCP/WebSocket handshake latency. It mirrors
// the WarmSocketPool concept from Alan-RIP-Dpi.
type warmPool struct {
	mu     sync.Mutex
	entry  *warmEntry
	dial   func(ctx context.Context) (net.Conn, error)
	closed bool
	refill bool
	maxAge time.Duration
}

type warmEntry struct {
	conn net.Conn
	born time.Time
}

func newWarmPool(dial func(ctx context.Context) (net.Conn, error)) *warmPool {
	p := &warmPool{dial: dial, maxAge: 10 * time.Second}
	go p.refillWorker()
	return p
}

// take returns a warm connection if available (and fresh), otherwise dials a
// new one. A replacement is warmed asynchronously.
func (p *warmPool) take(ctx context.Context) (net.Conn, error) {
	p.mu.Lock()
	e := p.entry
	p.entry = nil
	closed := p.closed
	p.mu.Unlock()
	if !closed {
		go p.maybeRefill()
	}
	if e != nil && time.Since(e.born) < p.maxAge {
		return e.conn, nil
	}
	if e != nil {
		_ = e.conn.Close()
	}
	return p.dial(ctx)
}

func (p *warmPool) maybeRefill() {
	p.mu.Lock()
	if p.closed || p.entry != nil || p.refill {
		p.mu.Unlock()
		return
	}
	p.refill = true
	p.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	conn, err := p.dial(ctx)
	cancel()
	var discard net.Conn
	p.mu.Lock()
	p.refill = false
	if err == nil && !p.closed && p.entry == nil {
		p.entry = &warmEntry{conn: conn, born: time.Now()}
		conn = nil
	}
	if conn != nil {
		discard = conn
	}
	p.mu.Unlock()
	if discard != nil {
		_ = discard.Close()
	}
}

func (p *warmPool) refillWorker() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		p.mu.Lock()
		closed := p.closed
		var stale net.Conn
		needs := p.entry == nil
		if p.entry != nil && time.Since(p.entry.born) >= p.maxAge {
			stale = p.entry.conn
			p.entry = nil
			needs = true
		}
		p.mu.Unlock()
		if stale != nil {
			_ = stale.Close()
		}
		if closed {
			return
		}
		if needs {
			p.maybeRefill()
		}
	}
}

func (p *warmPool) close() {
	p.mu.Lock()
	p.closed = true
	e := p.entry
	p.entry = nil
	p.mu.Unlock()
	if e != nil {
		_ = e.conn.Close()
	}
}
