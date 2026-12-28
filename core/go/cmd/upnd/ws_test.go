package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/upn-network/upn/core/go/internal/netpolicy"
	"github.com/upn-network/upn/core/go/internal/servervpn"
)

func writeClientsFixture(t *testing.T, token string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(token))
	path := filepath.Join(t.TempDir(), "clients.json")
	content := `[{"client_id":"client-1","auth_token_sha256":"` + hex.EncodeToString(sum[:]) + `","revoked":false}]`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func startEchoServer(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				_, _ = io.Copy(conn, conn)
				_ = conn.Close()
			}(c)
		}
	}()
	return ln
}

func readWSBytes(t *testing.T, ws *websocket.Conn, want int) []byte {
	t.Helper()
	var out []byte
	_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	for len(out) < want {
		_, msg, err := ws.ReadMessage()
		if err != nil {
			t.Fatalf("ws read (%d/%d bytes): %v", len(out), want, err)
		}
		out = append(out, msg...)
	}
	return out
}

func startTestListener(t *testing.T, allowRaw bool, policy netpolicy.Policy, clientsPath string) (string, *tls.Config) {
	t.Helper()
	dir := t.TempDir()
	tlsCfg, err := serverTLSConfig(serverFileConfig{
		Domain:      "localhost",
		TLSCertPath: filepath.Join(dir, "fullchain.pem"),
		TLSKeyPath:  filepath.Join(dir, "privkey.pem"),
	})
	if err != nil {
		t.Fatalf("serverTLSConfig: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	rt := &tunnelRuntime{
		expectedPeerID: "peer-1",
		clients:        newClientStore(clientsPath),
		getRaw: func() (*servervpn.RawServer, error) {
			return nil, errors.New("raw tunnel disabled in test")
		},
		policy:     policy,
		allowRaw:   allowRaw,
		limiter:    newIPLimiter(authAttemptsPerMinute, authBurst),
		handshakes: make(chan struct{}, maxHandshakeConcurrency),
		peers:      make(chan struct{}, 8),
	}
	go serveTunnelListener(ln, rt, tlsCfg)
	return ln.Addr().String(), tlsCfg
}

func TestTunnelListenerRequiresTLS(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef"
	clientsPath := writeClientsFixture(t, token)
	policy, err := netpolicy.New(true, nil)
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := startTestListener(t, true, policy, clientsPath)

	// Plain WebSocket (ws://) must be refused: every listener is TLS-only.
	ws, _, err := websocket.DefaultDialer.Dial("ws://"+addr+"/upn", nil)
	if err == nil {
		_ = ws.Close()
		t.Fatal("plaintext ws:// must be rejected")
	}

	// Plain TCP UPN1 must be dropped without an answer.
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "UPN1 peer-1 client-1 - "+token+"\n")
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 16)
	if n, err := conn.Read(buf); n != 0 || err == nil {
		t.Fatalf("plaintext TCP must be rejected, got %q err=%v", buf[:n], err)
	}
}

func TestTunnelListenerWSSAndRawTLS(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef"
	clientsPath := writeClientsFixture(t, token)
	echoLn := startEchoServer(t)
	policy, err := netpolicy.New(true, nil)
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := startTestListener(t, true, policy, clientsPath)
	header := "UPN1 peer-1 client-1 " + echoLn.Addr().String() + " " + token + "\n"

	// WSS (TLS WebSocket).
	wssDialer := websocket.Dialer{
		TLSClientConfig:  &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12},
		HandshakeTimeout: 5 * time.Second,
	}
	wss, _, err := wssDialer.Dial("wss://"+addr+"/upn", nil)
	if err != nil {
		t.Fatalf("wss dial: %v", err)
	}
	defer wss.Close()
	if err := wss.WriteMessage(websocket.BinaryMessage, []byte(header)); err != nil {
		t.Fatal(err)
	}
	if reply := readWSBytes(t, wss, len("OK\n")); string(reply) != "OK\n" {
		t.Fatalf("wss reply = %q", reply)
	}
	if err := wss.WriteMessage(websocket.BinaryMessage, []byte("hello wss")); err != nil {
		t.Fatal(err)
	}
	if echoed := readWSBytes(t, wss, len("hello wss")); string(echoed) != "hello wss" {
		t.Fatalf("wss echo = %q", echoed)
	}
	_ = wss.WriteControl(websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))

	// Raw UPN1 inside TLS on the same port.
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(header)); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "OK" {
		t.Fatalf("tls tcp reply = %q err=%v", line, err)
	}
	if _, err := conn.Write([]byte("hello tls")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("hello tls"))
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "hello tls" {
		t.Fatalf("tls tcp echo = %q err=%v", buf, err)
	}
}

func TestWebSocketOnlyListenerRejectsRawTLS(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef"
	clientsPath := writeClientsFixture(t, token)
	policy, err := netpolicy.New(true, nil)
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := startTestListener(t, false, policy, clientsPath)
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(conn, "UPN1 peer-1 client-1 - "+token+"\n")
	buf := make([]byte, 16)
	if n, err := conn.Read(buf); n != 0 || err == nil {
		t.Fatalf("raw stream on a WebSocket-only listener must be rejected, got %q err=%v", buf[:n], err)
	}

	// WSS still works on the same WebSocket-only listener.
	wssDialer := websocket.Dialer{
		TLSClientConfig:  &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12},
		HandshakeTimeout: 5 * time.Second,
	}
	wss, _, err := wssDialer.Dial("wss://"+addr+"/upn", nil)
	if err != nil {
		t.Fatalf("wss dial on ws-only listener: %v", err)
	}
	_ = wss.Close()
}
