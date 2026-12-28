package transport

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/upn-network/upn/core/go/internal/wsconn"
)

// dialWSClient opens a tuned TLS WebSocket (wss://) connection to the server's
// tunnel listener without sending the UPN1 control header yet. The server
// presents either a configured certificate or an auto-generated self-signed
// one, so certificate verification is intentionally skipped here.
func dialWSClient(ctx context.Context, endpoint string) (net.Conn, error) {
	url := "wss://" + endpoint + "/upn"
	dialer := websocket.Dialer{
		HandshakeTimeout: 8 * time.Second,
		ReadBufferSize:   32 * 1024,
		WriteBufferSize:  32 * 1024,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // self-signed certificates are generated on demand
			MinVersion:         tls.VersionTLS12,
			NextProtos:         []string{"http/1.1"},
		},
		NetDialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return dialTuned(dctx, addr)
		},
	}
	ws, _, err := dialer.DialContext(ctx, url, nil)
	if err != nil {
		return nil, fmt.Errorf("websocket dial: %w", err)
	}
	conn := wsconn.New(ws)
	tuneConn(conn)
	return conn, nil
}

// dialWSUPstream opens a WebSocket connection and authenticates a single
// proxied connection for target using the UPN1 control header.
func dialWSUPstream(ctx context.Context, endpoint, peerID, clientID, target, authToken string) (net.Conn, error) {
	conn, err := dialWSClient(ctx, endpoint)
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
