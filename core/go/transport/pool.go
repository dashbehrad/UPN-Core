package transport

import (
	"context"
	"net"
	"strings"
)

func (p *LocalProxy) takePooled(ctx context.Context, endpoint, mode, pin string) (net.Conn, error) {
	key := mode + "|" + endpoint + "|" + pin
	p.mu.Lock()
	pool := p.pool
	if pool == nil || p.poolKey != key {
		old := pool
		var dial func(context.Context) (net.Conn, error)
		if mode == "wss" {
			dial = func(dctx context.Context) (net.Conn, error) { return dialWSClient(dctx, endpoint, pin) }
		} else {
			dial = func(dctx context.Context) (net.Conn, error) { return dialTLSClient(dctx, endpoint, pin) }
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

func (p *LocalProxy) dialTCPPooled(ctx context.Context, endpoint, peerID, clientID, target, authToken, pin string) (net.Conn, error) {
	conn, err := p.takePooled(ctx, endpoint, "tcp", pin)
	if err != nil {
		return nil, err
	}
	first, resp, err := handshakeUPN1(ctx, conn, peerID, clientID, target, authToken)
	if err == nil {
		return first, nil
	}
	return p.retryFresh(ctx, endpoint, peerID, clientID, target, authToken, pin, resp, err, false)
}

func (p *LocalProxy) dialWSPooled(ctx context.Context, endpoint, peerID, clientID, target, authToken, pin string) (net.Conn, error) {
	conn, err := p.takePooled(ctx, endpoint, "wss", pin)
	if err != nil {
		return nil, err
	}
	first, resp, err := handshakeUPN1(ctx, conn, peerID, clientID, target, authToken)
	if err == nil {
		return first, nil
	}
	return p.retryFresh(ctx, endpoint, peerID, clientID, target, authToken, pin, resp, err, true)
}

// retryFresh retries once on a freshly dialed connection, because a pooled
// socket may have been closed by the server while idle. The credential line is
// never dropped or altered: a server that rejects the token is reported as
// ErrHandshakeRejected (fail closed).
func (p *LocalProxy) retryFresh(ctx context.Context, endpoint, peerID, clientID, target, authToken, pin, resp string, firstErr error, ws bool) (net.Conn, error) {
	dial := func() (net.Conn, error) {
		if ws {
			return dialWSClient(ctx, endpoint, pin)
		}
		return dialTLSClient(ctx, endpoint, pin)
	}
	fresh, derr := dial()
	if derr != nil {
		return nil, firstErr
	}
	c, resp2, lerr := handshakeUPN1(ctx, fresh, peerID, clientID, target, authToken)
	if lerr == nil {
		return c, nil
	}
	if strings.Contains(resp2, "ERR unauthorized_client") || strings.Contains(resp, "ERR unauthorized_client") {
		return nil, ErrHandshakeRejected
	}
	return nil, lerr
}
