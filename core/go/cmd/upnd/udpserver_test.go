package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/netpolicy"
	"github.com/upn-network/upn/core/go/internal/servervpn"
	"github.com/upn-network/upn/core/go/internal/udpsession"
)

func writeTestClients(t *testing.T, token string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(token))
	path := filepath.Join(t.TempDir(), "clients.json")
	content := `[{"client_id":"client-1","auth_token_sha256":"` + hex.EncodeToString(sum[:]) + `","revoked":false}]`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestUDPServerRelaysKCPStreamAndRejectsBadAuth(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef"
	clientsPath := writeTestClients(t, token)

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				_, _ = io.Copy(conn, conn)
				_ = conn.Close()
			}(c)
		}
	}()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	policy, err := netpolicy.New(true, nil)
	if err != nil {
		t.Fatal(err)
	}
	getRaw := func() (*servervpn.RawServer, error) {
		return nil, errors.New("raw tunnel disabled in test")
	}
	udpSrv := newUDPServer(pc, "peer-1", clientsPath, getRaw, policy)
	go udpSrv.serve()

	serverAddr := pc.LocalAddr().(*net.UDPAddr)
	clientConn, err := net.DialUDP("udp", nil, serverAddr)
	if err != nil {
		t.Fatal(err)
	}
	conv := uint32(4242)
	sess := udpsession.New(conv, func(pkt []byte) error {
		out := make([]byte, 1+len(pkt))
		out[0] = udpsession.TagKCP
		copy(out[1:], pkt)
		_, werr := clientConn.Write(out)
		return werr
	}, 5*time.Second, func() { _ = clientConn.Close() })
	defer sess.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := clientConn.Read(buf)
			if err != nil {
				return
			}
			if n > 1 && buf[0] == udpsession.TagKCP {
				sess.Deliver(append([]byte(nil), buf[1:n]...))
			}
		}
	}()

	_ = sess.SetDeadline(time.Now().Add(5 * time.Second))
	handshake := "UPN1U peer-1 client-1 " + echoLn.Addr().String() + " " + token + "\n"
	if _, err := sess.Write([]byte(handshake)); err != nil {
		t.Fatal(err)
	}
	reply, err := readLineLimit(sess, 256)
	if err != nil {
		t.Fatalf("reading handshake reply: %v", err)
	}
	if reply != "OK" {
		t.Fatalf("handshake reply = %q, want OK", reply)
	}
	_ = sess.SetDeadline(time.Time{})

	if _, err := sess.Write([]byte("hello over udp")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("hello over udp"))
	_ = sess.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(sess, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(got) != "hello over udp" {
		t.Fatalf("echo = %q", got)
	}

	// Wrong token from a separate client must be rejected.
	badConn, err := net.DialUDP("udp", nil, serverAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer badConn.Close()
	badSess := udpsession.New(9999, func(pkt []byte) error {
		out := make([]byte, 1+len(pkt))
		out[0] = udpsession.TagKCP
		copy(out[1:], pkt)
		_, werr := badConn.Write(out)
		return werr
	}, 5*time.Second, nil)
	defer badSess.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := badConn.Read(buf)
			if err != nil {
				return
			}
			if n > 1 && buf[0] == udpsession.TagKCP {
				badSess.Deliver(append([]byte(nil), buf[1:n]...))
			}
		}
	}()
	_ = badSess.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := badSess.Write([]byte("UPN1U peer-1 client-1 example.com:80 wrongtoken\n")); err != nil {
		t.Fatal(err)
	}
	badReply, err := readLineLimit(badSess, 256)
	if err != nil {
		t.Fatalf("reading reject reply: %v", err)
	}
	if !strings.Contains(badReply, "ERR unauthorized_client") {
		t.Fatalf("bad auth reply = %q", badReply)
	}
}

func TestUDPServerRawHandshakeWithoutTunnel(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef"
	clientsPath := writeTestClients(t, token)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	getRaw := func() (*servervpn.RawServer, error) {
		return nil, errors.New("TUN unavailable")
	}
	udpSrv := newUDPServer(pc, "peer-1", clientsPath, getRaw, netpolicy.StrictPolicy())
	go udpSrv.serve()

	clientConn, err := net.DialUDP("udp", nil, pc.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()
	if _, err := clientConn.Write([]byte("UPN2U peer-1 client-1 " + token)); err != nil {
		t.Fatal(err)
	}
	_ = clientConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 512)
	n, err := clientConn.Read(buf)
	if err != nil {
		t.Fatalf("no reply: %v", err)
	}
	if !strings.HasPrefix(string(buf[:n]), "ERR tunnel_unavailable") {
		t.Fatalf("reply = %q", string(buf[:n]))
	}
}
