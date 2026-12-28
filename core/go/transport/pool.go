package transport

import (
	"context"
	"net"
	"strings"
)

func (p *LocalProxy) takePooled(ctx context.Context, endpoint, mode string) (net.Conn, error) {
	key := mode + "|" + endpoint
	p.mu.Lock()
	pool := p.pool
	if pool == nil || p.poolKey != key {
		old := pool
		var dial func(context.Context) (net.Conn, error)
		if mode == "wss" {
			dial = func(dctx context.Context) (net.Conn, error) { return dialWSClient(dctx, endpoint) }
		} else {
			dial = func(dctx context.Context) (net.Conn, error) { return dialTuned(dctx, endpoint) }
		}
		pool = newWarmPool(dial)
		p.pool = pool
		p.poolKey = key
		p.mu.Unlock()
		if old != nil {
			old.close()
		}
	} else {
		p.mu.Unlock()
	}
	return pool.take(ctx)
}

func (p *LocalProxy) dialTCPPooled(ctx context.Context, endpoint, peerID, clientID, target, authToken string) (net.Conn, error) {
	conn, err := p.takePooled(ctx, endpoint, "tcp")
	if err != nil {
		return nil, err
	}
	first, resp, err := handshakeUPN1(ctx, conn, peerID, clientID, target, authToken)
	if err == nil {
		return first, nil
	}
	// One fresh retry (covers stale warm sockets), with legacy header fallback
	// for servers predating token binding.
	return p.retryFresh(ctx, endpoint, peerID, clientID, target, authToken, resp, err, false)
}

func (p *LocalProxy) dialWSPooled(ctx context.Context, endpoint, peerID, clientID, target, authToken string) (net.Conn, error) {
	conn, err := p.takePooled(ctx, endpoint, "wss")
	if err != nil {
		return nil, err
	}
	first, resp, err := handshakeUPN1(ctx, conn, peerID, clientID, target, authToken)
	if err == nil {
		return first, nil
	}
	return p.retryFresh(ctx, endpoint, peerID, clientID, target, authToken, resp, err, true)
}

func (p *LocalProxy) retryFresh(ctx context.Context, endpoint, peerID, clientID, target, authToken, resp string, firstErr error, ws bool) (net.Conn, error) {
	dial := func() (net.Conn, error) {
		if ws {
			return dialWSClient(ctx, endpoint)
		}
		return dialTuned(ctx, endpoint)
	}
	useLegacy := authToken != "" && strings.Contains(resp, "ERR invalid_header")
	for attempt := 0; attempt < 2; attempt++ {
		fresh, derr := dial()
		if derr != nil {
			return nil, firstErr
		}
		line := authToken
		if useLegacy {
			line = ""
		}
		c, resp2, lerr := handshakeUPN1(ctx, fresh, peerID, clientID, target, line)
		if lerr == nil {
			return c, nil
		}
		if authToken != "" && strings.Contains(resp2, "ERR invalid_header") && !useLegacy {
			useLegacy = true
			continue
		}
		return nil, lerr
	}
	return nil, firstErr
}
