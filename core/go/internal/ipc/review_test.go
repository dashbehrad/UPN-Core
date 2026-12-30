package ipc

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/controller"
)

// TestSubscribeEventsReleasesSlotOnClientDisconnect covers L6: an event
// subscriber that disconnects without receiving any event must free its
// connection slot (the handler watches the read side for EOF).
func TestSubscribeEventsReleasesSlotOnClientDisconnect(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	sock := filepath.Join(t.TempDir(), "upn.sock")
	ctrl := controller.NewController()
	srv := NewServer(ctrl, strings.Repeat("d", 64), "1.0-test")
	go func() { _ = srv.ListenAndServeUnix(sock) }()
	defer srv.Close()

	dial := func() net.Conn {
		var conn net.Conn
		var err error
		for i := 0; i < 50; i++ {
			conn, err = net.Dial("unix", sock)
			if err == nil {
				return conn
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("dial unix socket: %v", err)
		return nil
	}

	conn := dial()
	enc := json.NewEncoder(conn)
	if err := enc.Encode(Request{
		RequestID:       "sub-1",
		ProtocolVersion: ProtocolVersion,
		AuthToken:       strings.Repeat("d", 64),
		Operation:       "subscribe_events",
	}); err != nil {
		t.Fatalf("encode subscribe: %v", err)
	}
	scanner := bufio.NewScanner(conn)
	if !scanner.Scan() {
		t.Fatal("no response to subscribe_events")
	}
	var resp Response
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		t.Fatalf("decode subscribe response: %v", err)
	}
	if !resp.Success {
		t.Fatalf("subscribe_events failed: %+v", resp.Error)
	}
	// The slot is held while the subscriber is connected.
	deadline := time.Now().Add(2 * time.Second)
	for len(srv.slots) != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("slots in use = %d, want 1 while subscribed", len(srv.slots))
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Disconnect without any event being sent.
	_ = conn.Close()
	deadline = time.Now().Add(3 * time.Second)
	for len(srv.slots) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("slots in use = %d after the subscriber disconnected, want 0 (L6)", len(srv.slots))
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The server still accepts a normal request afterwards.
	c2 := dial()
	defer c2.Close()
	_ = json.NewEncoder(c2).Encode(Request{
		RequestID:       "status-1",
		ProtocolVersion: ProtocolVersion,
		AuthToken:       strings.Repeat("d", 64),
		Operation:       "get_status",
	})
	sc := bufio.NewScanner(c2)
	if !sc.Scan() {
		t.Fatal("no response to get_status after a subscriber disconnected")
	}
	var status Response
	if err := json.Unmarshal(sc.Bytes(), &status); err != nil || !status.Success {
		t.Fatalf("get_status response = %s (err %v)", sc.Bytes(), err)
	}
}

// Review M14: the loopback TCP IPC listener makes the server prove it knows
// the token before the client sends anything authenticated.
func TestLoopbackHandshakeRejectsWrongMAC(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	server, client := net.Pipe()
	defer client.Close()
	errCh := make(chan error, 1)
	go func() { errCh <- loopbackHandshake(server, token) }()
	dec := json.NewDecoder(client)
	var hello loopbackHello
	if err := dec.Decode(&hello); err != nil {
		t.Fatalf("decode hello: %v", err)
	}
	if hello.Hello != 1 || len(hello.Nonce) != 64 {
		t.Fatalf("unexpected hello %+v", hello)
	}
	if _, err := io.WriteString(client, `{"upn_ipc_auth":"deadbeef"}`+"\n"); err != nil {
		t.Fatal(err)
	}
	var res loopbackAuthResult
	if err := dec.Decode(&res); err != nil {
		t.Fatalf("decode verdict: %v", err)
	}
	if res.OK {
		t.Fatal("server accepted a wrong HMAC")
	}
	if err := <-errCh; err == nil {
		t.Fatal("handshake succeeded with a wrong HMAC")
	}
}

func TestLoopbackHandshakeAcceptsTokenProof(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	server, client := net.Pipe()
	defer client.Close()
	errCh := make(chan error, 1)
	go func() { errCh <- loopbackHandshake(server, token) }()
	dec := json.NewDecoder(client)
	var hello loopbackHello
	if err := dec.Decode(&hello); err != nil {
		t.Fatalf("decode hello: %v", err)
	}
	// Two handshakes with the same token must use different nonces.
	auth, _ := json.Marshal(loopbackAuth{Auth: LoopbackAuthMAC(token, hello.Nonce)})
	if _, err := client.Write(append(auth, '\n')); err != nil {
		t.Fatal(err)
	}
	var res loopbackAuthResult
	if err := dec.Decode(&res); err != nil {
		t.Fatalf("decode verdict: %v", err)
	}
	if !res.OK {
		t.Fatal("server rejected the correct HMAC")
	}
	if err := <-errCh; err != nil {
		t.Fatalf("handshake: %v", err)
	}
	// The handshake must not swallow bytes of the following request.
	writeErr := make(chan error, 1)
	go func() {
		_, werr := io.WriteString(client, `{"operation":"get_status"}`+"\n")
		writeErr <- werr
	}()
	buf := make([]byte, 64)
	n, err := server.Read(buf)
	if err != nil {
		t.Fatalf("read request after handshake: %v", err)
	}
	if string(buf[:n]) != `{"operation":"get_status"}`+"\n" {
		t.Fatalf("request after handshake = %q", buf[:n])
	}
	if err := <-writeErr; err != nil {
		t.Fatal(err)
	}
}

func TestLoopbackHandshakeNoncesAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 8; i++ {
		server, client := net.Pipe()
		errCh := make(chan error, 1)
		go func() { errCh <- loopbackHandshake(server, "tok") }()
		var hello loopbackHello
		if err := json.NewDecoder(client).Decode(&hello); err != nil {
			t.Fatalf("decode hello: %v", err)
		}
		if seen[hello.Nonce] {
			t.Fatalf("nonce reused: %s", hello.Nonce)
		}
		seen[hello.Nonce] = true
		client.Close()
		<-errCh
	}
}
