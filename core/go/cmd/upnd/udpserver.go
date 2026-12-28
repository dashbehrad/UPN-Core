package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/upn-network/upn/core/go/internal/netpolicy"
	"github.com/upn-network/upn/core/go/internal/servervpn"
	"github.com/upn-network/upn/core/go/internal/udpsession"
)

const (
	udpSessionIdle      = 120 * time.Second
	udpRawClientIdle    = 45 * time.Second
	udpHandshakeTimeout = 8 * time.Second
	maxUDPSessions      = 256
)

// udpServer handles the server side of the UDP transport shared by the desktop
// reliable-stream mode (KCP, UPN1U) and the Android raw IPv4 datagram mode
// (UPN2U). Both are authenticated with the same client credentials as the TCP
// tunnel and evaluated by the same egress policy.
type udpServer struct {
	pc           net.PacketConn
	expectedPeer string
	clientsPath  string
	getRaw       rawTunnelGetter
	policy       netpolicy.Policy

	mu       sync.Mutex
	sessions map[string]*udpsession.Session
	raw      map[string]*rawUDPBinding
}

type rawUDPBinding struct {
	addr     net.Addr
	ip       [4]byte
	raw      *servervpn.RawServer
	detach   func()
	lastSeen atomic.Int64
}

func newUDPServer(pc net.PacketConn, expectedPeer, clientsPath string, getRaw rawTunnelGetter, policy netpolicy.Policy) *udpServer {
	return &udpServer{
		pc:           pc,
		expectedPeer: expectedPeer,
		clientsPath:  clientsPath,
		getRaw:       getRaw,
		policy:       policy,
		sessions:     make(map[string]*udpsession.Session),
		raw:          make(map[string]*rawUDPBinding),
	}
}

func (u *udpServer) serve() {
	go u.cleanupRaw()
	buf := make([]byte, 65535)
	for {
		n, addr, err := u.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		switch buf[0] {
		case udpsession.TagKCP:
			if n > 1 {
				u.handleKCP(addr, buf[1:n])
			}
		case 'U':
			u.handleRawHandshake(addr, string(buf[:n]))
		case udpsession.TagRaw:
			if n > 1 {
				u.handleRawPacket(addr, buf[1:n])
			}
		case udpsession.TagKeepalive:
			u.touchRaw(addr)
		}
	}
}

func (u *udpServer) handleKCP(addr net.Addr, payload []byte) {
	if len(payload) < 5 {
		return
	}
	conv := binary.LittleEndian.Uint32(payload[:4])
	key := addr.String() + "/" + strconv.FormatUint(uint64(conv), 10)
	u.mu.Lock()
	sess := u.sessions[key]
	if sess == nil {
		if len(u.sessions) >= maxUDPSessions {
			u.mu.Unlock()
			return
		}
		remote := addr
		send := func(pkt []byte) error {
			out := make([]byte, 1+len(pkt))
			out[0] = udpsession.TagKCP
			copy(out[1:], pkt)
			_, err := u.pc.WriteTo(out, remote)
			return err
		}
		sessionKey := key
		sess = udpsession.New(conv, send, udpSessionIdle, func() {
			u.mu.Lock()
			delete(u.sessions, sessionKey)
			u.mu.Unlock()
		})
		u.sessions[key] = sess
		go u.handleStream(sess)
	}
	u.mu.Unlock()
	sess.Deliver(payload)
}

func (u *udpServer) handleStream(sess *udpsession.Session) {
	_ = sess.SetReadDeadline(time.Now().Add(udpHandshakeTimeout))
	line, err := readLineLimit(sess, 512)
	if err != nil {
		sess.Close()
		return
	}
	parts := strings.Fields(line)
	if len(parts) < 4 || len(parts) > 5 || parts[0] != "UPN1U" {
		rejectUDPStream(sess, "ERR invalid_header")
		return
	}
	peerID, clientID, target := parts[1], parts[2], parts[3]
	authToken := ""
	if len(parts) == 5 {
		authToken = parts[4]
	}
	if !peerMatches(u.expectedPeer, peerID) {
		rejectUDPStream(sess, "ERR invalid_peer")
		return
	}
	if !authorized(u.clientsPath, clientID, authToken) {
		rejectUDPStream(sess, "ERR unauthorized_client")
		return
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		rejectUDPStream(sess, "ERR invalid_target")
		return
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 || host == "" {
		rejectUDPStream(sess, "ERR invalid_target")
		return
	}
	resolveCtx, cancelResolve := context.WithTimeout(context.Background(), netpolicy.ResolveTimeout)
	addrIP, err := u.policy.ResolveAllowed(resolveCtx, host)
	cancelResolve()
	if err != nil {
		if errors.Is(err, netpolicy.ErrDestinationDenied) {
			rejectUDPStream(sess, "ERR destination_denied")
		} else {
			rejectUDPStream(sess, "ERR dial_failed")
		}
		return
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	remote, err := dialer.Dial("tcp", net.JoinHostPort(addrIP.String(), portStr))
	if err != nil {
		rejectUDPStream(sess, "ERR dial_failed")
		return
	}
	_ = sess.SetReadDeadline(time.Time{})
	if _, err := sess.Write([]byte("OK\n")); err != nil {
		sess.Close()
		_ = remote.Close()
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(remote, sess)
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(sess, remote)
		_ = sess.CloseWrite()
	}()
	wg.Wait()
	sess.Close()
	_ = remote.Close()
}

func rejectUDPStream(sess *udpsession.Session, line string) {
	_, _ = sess.Write([]byte(line + "\n"))
	time.Sleep(120 * time.Millisecond)
	sess.Close()
}

func (u *udpServer) handleRawHandshake(addr net.Addr, datagram string) {
	parts := strings.Fields(datagram)
	if len(parts) < 3 || len(parts) > 4 || parts[0] != "UPN2U" {
		return
	}
	peerID, clientID := parts[1], parts[2]
	authToken := ""
	if len(parts) == 4 {
		authToken = parts[3]
	}
	if !peerMatches(u.expectedPeer, peerID) {
		u.sendRawReply(addr, "ERR invalid_peer")
		return
	}
	if !authorized(u.clientsPath, clientID, authToken) {
		u.sendRawReply(addr, "ERR unauthorized_client")
		return
	}
	raw, err := u.getRaw()
	if err != nil {
		log.Printf("upn: UDP raw tunnel unavailable: %v", err)
		u.sendRawReply(addr, "ERR tunnel_unavailable")
		return
	}
	ip, err := raw.Reserve()
	if err != nil {
		u.sendRawReply(addr, "ERR pool_exhausted")
		return
	}
	binding := &rawUDPBinding{addr: addr, ip: ip, raw: raw}
	binding.detach = raw.AttachClient(ip, func(pkt []byte) {
		out := make([]byte, 1+len(pkt))
		out[0] = udpsession.TagRaw
		copy(out[1:], pkt)
		_, _ = u.pc.WriteTo(out, addr)
	})
	binding.lastSeen.Store(time.Now().UnixNano())
	key := addr.String()
	u.mu.Lock()
	old := u.raw[key]
	u.raw[key] = binding
	u.mu.Unlock()
	if old != nil {
		old.detach()
	}
	mtu, dns := raw.Info()
	u.sendRawReply(addr, fmt.Sprintf("OK %s %d %s", servervpn.FormatIPv4(ip), mtu, dns))
}

func (u *udpServer) handleRawPacket(addr net.Addr, pkt []byte) {
	key := addr.String()
	u.mu.Lock()
	b := u.raw[key]
	u.mu.Unlock()
	if b == nil {
		return
	}
	b.lastSeen.Store(time.Now().UnixNano())
	b.raw.InjectClientPacket(b.ip, pkt)
}

func (u *udpServer) touchRaw(addr net.Addr) {
	key := addr.String()
	u.mu.Lock()
	b := u.raw[key]
	u.mu.Unlock()
	if b != nil {
		b.lastSeen.Store(time.Now().UnixNano())
	}
}

func (u *udpServer) sendRawReply(addr net.Addr, reply string) {
	_, _ = u.pc.WriteTo([]byte(reply), addr)
}

func (u *udpServer) cleanupRaw() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		now := time.Now().UnixNano()
		var expired []*rawUDPBinding
		u.mu.Lock()
		for key, b := range u.raw {
			if now-b.lastSeen.Load() > int64(udpRawClientIdle) {
				delete(u.raw, key)
				expired = append(expired, b)
			}
		}
		u.mu.Unlock()
		for _, b := range expired {
			b.detach()
		}
	}
}

// readLineLimit reads a newline-terminated line from r without buffering past
// the delimiter, so the same reader can continue with stream data afterwards.
func readLineLimit(r io.Reader, max int) (string, error) {
	buf := make([]byte, 0, 64)
	one := make([]byte, 1)
	for len(buf) < max {
		n, err := r.Read(one)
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
	return "", errors.New("line too long")
}
