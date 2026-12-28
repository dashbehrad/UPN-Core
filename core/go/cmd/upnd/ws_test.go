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

func TestTunnelListenerWebSocketAndTCP(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef"
	clientsPath := writeClientsFixture(t, token)
	echoLn := startEchoServer(t)
	policy, err := netpolicy.New(true, nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tlsCfg := serverTLSConfig(serverFileConfig{Domain: "localhost"})
	if tlsCfg == nil {
		t.Fatal("server TLS config was not generated")
	}
	go serveTunnelListener(ln, "peer-1", clientsPath, func() (*servervpn.RawServer, error) {
		return nil, errors.New("raw tunnel disabled in test")
	}, policy, tlsCfg)

	// WebSocket upgrade shares the same port as plain UPN connections.
	ws, _, err := websocket.DefaultDialer.Dial("ws://"+ln.Addr().String()+"/upn", nil)
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer ws.Close()
	header := "UPN1 peer-1 client-1 " + echoLn.Addr().String() + " " + token + "\n"
	if err := ws.WriteMessage(websocket.BinaryMessage, []byte(header)); err != nil {
		t.Fatal(err)
	}
	reply := readWSBytes(t, ws, len("OK\n"))
	if string(reply) != "OK\n" {
		t.Fatalf("ws reply = %q", reply)
	}
	if err := ws.WriteMessage(websocket.BinaryMessage, []byte("hello ws")); err != nil {
		t.Fatal(err)
	}
	echoed := readWSBytes(t, ws, len("hello ws"))
	if string(echoed) != "hello ws" {
		t.Fatalf("ws echo = %q", echoed)
	}
	_ = ws.WriteControl(websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))

	// WSS (TLS WebSocket) must work on the same port as plain WS/TCP.
	wssDialer := websocket.Dialer{
		TLSClientConfig:  &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12},
		HandshakeTimeout: 5 * time.Second,
	}
	wss, _, err := wssDialer.Dial("wss://"+ln.Addr().String()+"/upn", nil)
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

	// Plain TCP sharing the same port must keep working.
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(header)); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "OK" {
		t.Fatalf("tcp reply = %q err=%v", line, err)
	}
	if _, err := conn.Write([]byte("hello tcp")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, len("hello tcp"))
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "hello tcp" {
		t.Fatalf("tcp echo = %q err=%v", buf, err)
	}
}
