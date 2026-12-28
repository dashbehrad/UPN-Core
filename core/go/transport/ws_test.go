package transport

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/upn-network/upn/core/go/internal/wsconn"
)

func TestDialWSUPstreamEchoAndHalfClose(t *testing.T) {
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		conn := wsconn.New(ws)
		defer conn.Close()
		br := bufio.NewReader(conn)
		line, err := br.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "UPN1 peer-1 client-1 example.com:80 token-1") {
			return
		}
		if _, err := conn.Write([]byte("OK\n")); err != nil {
			return
		}
		_, _ = io.Copy(conn, br)
		_ = conn.CloseWrite()
	}))
	defer srv.Close()

	pin, err := CertPin(srv.Certificate())
	if err != nil {
		t.Fatal(err)
	}
	endpoint := strings.TrimPrefix(srv.URL, "https://")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialWSUPstream(ctx, endpoint, "peer-1", "client-1", "example.com:80", "token-1", pin)
	if err != nil {
		t.Fatalf("dialWSUPstream: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		if err := cw.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	} else {
		t.Fatal("websocket transport must support CloseWrite")
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q", buf)
	}
	rest, _ := io.ReadAll(conn)
	if len(rest) != 0 {
		t.Fatalf("unexpected trailing data: %q", rest)
	}
}

func TestDialWSRejectsUnpinnedOrMismatchedServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request reached an unpinned server")
	}))
	defer srv.Close()
	endpoint := strings.TrimPrefix(srv.URL, "https://")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := dialWSClient(ctx, endpoint, ""); !errors.Is(err, ErrServerPinMissing) {
		t.Fatalf("empty pin error = %v, want ErrServerPinMissing", err)
	}
	_, otherPin := newTestCert(t)
	if _, err := dialWSClient(ctx, endpoint, otherPin); !errors.Is(err, ErrServerPinMismatch) {
		t.Fatalf("wrong pin error = %v, want ErrServerPinMismatch", err)
	}
}
