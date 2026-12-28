package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/upn-network/upn/core/go/internal/wsconn"
)

// dialWSClient opens a tuned TLS WebSocket (wss://) connection to the server's
// tunnel listener without sending the UPN1 control header yet. The server
// certificate must match pin (base64 SHA-256 of the SPKI); there is no
// unpinned fallback.
func dialWSClient(ctx context.Context, endpoint, pin string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		host = endpoint
	}
	tlsCfg, err := pinnedTLSConfig(host, pin)
	if err != nil {
		return nil, err
	}
	url := "wss://" + endpoint + "/upn"
	dialer := websocket.Dialer{
		HandshakeTimeout: 8 * time.Second,
		ReadBufferSize:   32 * 1024,
		WriteBufferSize:  32 * 1024,
		TLSClientConfig:  tlsCfg,
		NetDialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return dialTuned(dctx, addr)
		},
	}
	ws, _, err := dialer.DialContext(ctx, url, nil)
	if err != nil {
		if errors.Is(err, ErrServerPinMismatch) || errors.Is(err, ErrServerPinMissing) {
			return nil, err
		}
		return nil, fmt.Errorf("websocket dial: %w", err)
	}
	conn := wsconn.New(ws)
	tuneConn(conn)
	return conn, nil
}

// dialTLSClient opens a pinned TLS connection and returns the raw TLS stream.
// This is the "tcp" transport: UPN1/UPN2 lines run directly inside TLS instead
// of inside a WebSocket. Plaintext tunnel connections are no longer accepted.
func dialTLSClient(ctx context.Context, endpoint, pin string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		host = endpoint
	}
	tlsCfg, err := pinnedTLSConfig(host, pin)
	if err != nil {
		return nil, err
	}
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 8 * time.Second, Control: mssControl},
		Config:    tlsCfg,
	}
	conn, err := d.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		if errors.Is(err, ErrServerPinMismatch) || errors.Is(err, ErrServerPinMissing) {
			return nil, err
		}
		return nil, fmt.Errorf("tls dial: %w", err)
	}
	if tc, ok := conn.(*tls.Conn); ok {
		tuneConn(tc.NetConn())
	}
	return conn, nil
}

// dialWSUPstream opens a WebSocket connection and authenticates a single
// proxied connection for target using the UPN1 control header.
func dialWSUPstream(ctx context.Context, endpoint, peerID, clientID, target, authToken, pin string) (net.Conn, error) {
	conn, err := dialWSClient(ctx, endpoint, pin)
	if err != nil {
		return nil, err
	}
	c, resp, herr := handshakeUPN1(ctx, conn, peerID, clientID, target, authToken)
	if herr == nil {
		return c, nil
	}
	if strings.Contains(resp, "ERR unauthorized_client") || strings.Contains(resp, "ERR invalid_peer") {
		return nil, fmt.Errorf("%w: %s", ErrHandshakeRejected, resp)
	}
	return nil, herr
}
