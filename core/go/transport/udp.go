package transport

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/upn-network/upn/core/go/internal/udpsession"
)

func randomConv() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uint32(time.Now().UnixNano())
	}
	conv := binary.BigEndian.Uint32(b[:])
	if conv == 0 {
		return 1
	}
	return conv
}

// dialUDPUpstream opens a reliable KCP stream to the server's UDP tunnel port
// and authenticates a single proxied connection for target.
func dialUDPUpstream(ctx context.Context, endpoint, peerID, clientID, target, authToken string) (net.Conn, error) {
	serverAddr, err := net.ResolveUDPAddr("udp", endpoint)
	if err != nil {
		return nil, err
	}
	udpConn, err := net.DialUDP("udp", nil, serverAddr)
	if err != nil {
		return nil, err
	}
	sess := udpsession.New(randomConv(), func(pkt []byte) error {
		out := make([]byte, 1+len(pkt))
		out[0] = udpsession.TagKCP
		copy(out[1:], pkt)
		_, werr := udpConn.Write(out)
		return werr
	}, 120*time.Second, func() { _ = udpConn.Close() })

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(12 * time.Second)
	}
	_ = sess.SetDeadline(deadline)
	ctxDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			sess.Close()
		case <-ctxDone:
		}
	}()
	defer close(ctxDone)

	var header string
	if authToken != "" {
		header = fmt.Sprintf("UPN1U %s %s %s %s\n", peerID, clientID, target, authToken)
	} else {
		header = fmt.Sprintf("UPN1U %s %s %s\n", peerID, clientID, target)
	}
	if _, err := sess.Write([]byte(header)); err != nil {
		sess.Close()
		return nil, err
	}
	reply, err := readReplyLine(sess, 256)
	if err != nil {
		sess.Close()
		return nil, err
	}
	_ = sess.SetDeadline(time.Time{})
	if strings.HasPrefix(reply, "OK") {
		return sess, nil
	}
	sess.Close()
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
