package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/upn-network/upn/core/go/internal/wsconn"
)

// dialWSUPstream opens a WebSocket connection to the server's tunnel listener
// and authenticates a single proxied connection for target using the same
// UPN1 control header as the TCP transport.
func dialWSUPstream(ctx context.Context, endpoint, peerID, clientID, target, authToken string) (net.Conn, error) {
	url := "ws://" + endpoint + "/upn"
	dialer := websocket.Dialer{
		HandshakeTimeout: 8 * time.Second,
		ReadBufferSize:   32 * 1024,
		WriteBufferSize:  32 * 1024,
	}
	ws, _, err := dialer.DialContext(ctx, url, nil)
	if err != nil {
		return nil, fmt.Errorf("websocket dial: %w", err)
	}
	conn := wsconn.New(ws)

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(12 * time.Second)
	}
	_ = conn.SetDeadline(deadline)

	var header string
	if authToken != "" {
		header = fmt.Sprintf("UPN1 %s %s %s %s\n", peerID, clientID, target, authToken)
	} else {
		header = fmt.Sprintf("UPN1 %s %s %s\n", peerID, clientID, target)
	}
	if _, err := conn.Write([]byte(header)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	reply, err := readReplyLine(conn, 256)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	if strings.HasPrefix(reply, "OK") {
		return conn, nil
	}
	_ = conn.Close()
	resp := strings.TrimSpace(reply)
	if strings.Contains(resp, "ERR unauthorized_client") || strings.Contains(resp, "ERR invalid_peer") {
		return nil, fmt.Errorf("%w: %s", ErrHandshakeRejected, resp)
	}
	return nil, fmt.Errorf("upstream rejected tunnel: %s", resp)
}

func readReplyLine(conn net.Conn, max int) (string, error) {
	buf := make([]byte, 0, 64)
	one := make([]byte, 1)
	for len(buf) < max {
		n, err := conn.Read(one)
		if n > 0 {
			if one[0] == '\n' {
				return strings.TrimRight(string(buf), "\r"), nil
			}
			buf = append(buf, one[0])
		}
		if err != nil {
			return "", err
		}
	}
	return "", errors.New("upstream handshake response too long")
}
