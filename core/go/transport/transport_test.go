package transport

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

const transportTestToken = "0123456789abcdef0123456789abcdef0123456789abcdef"

// fakeUpn1 mimics upnd handshake behaviour, including pre-token servers.
type fakeUpn1 struct {
	ln       net.Listener
	legacy   bool
	reject   bool
	lastLine chan string
}

func startFakeUpn1(t *testing.T, legacy, reject bool) *fakeUpn1 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeUpn1{ln: ln, legacy: legacy, reject: reject, lastLine: make(chan string, 16)}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go f.handle(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *fakeUpn1) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return
	}
	f.lastLine <- line
	parts := strings.Fields(line)
	if f.legacy && len(parts) == 5 {
		_, _ = io.WriteString(conn, "ERR invalid_header\n")
		return
	}
	if f.legacy {
		// Old servers understand only the 4-field line: the verification
		// sentinel fails like a normal dial, while real targets relay.
		if len(parts) == 4 && parts[3] == "-" {
			_, _ = io.WriteString(conn, "ERR dial_failed\n")
			return
		}
		if len(parts) == 4 {
			_, _ = io.WriteString(conn, "OK\n")
			_, _ = io.WriteString(conn, "payload-"+parts[3])
			return
		}
		_, _ = io.WriteString(conn, "ERR invalid_header\n")
		return
	}
	if len(parts) != 5 || parts[1] != "peer-1" || parts[2] != "client-1" || parts[4] != transportTestToken {
		_, _ = io.WriteString(conn, "ERR unauthorized_client\n")
		return
	}
	if f.reject {
		_, _ = io.WriteString(conn, "ERR unauthorized_client\n")
		return
	}
	if parts[3] == "-" {
		_, _ = io.WriteString(conn, "OK\n")
		return
	}
	_, _ = io.WriteString(conn, "OK\n")
	_, _ = io.WriteString(conn, "payload-"+parts[3])
}

func TestVerifySessionSucceedsWithBoundToken(t *testing.T) {
	f := startFakeUpn1(t, false, false)
	rtt, err := VerifySession(context.Background(), f.ln.Addr().String(), "peer-1", "client-1", transportTestToken)
	if err != nil {
		t.Fatalf("VerifySession: %v", err)
	}
	if rtt <= 0 {
		t.Fatalf("expected positive handshake RTT, got %v", rtt)
	}
	if got := <-f.lastLine; !strings.HasPrefix(got, "UPN1 peer-1 client-1 - "+transportTestToken) {
		t.Fatalf("unexpected control line %q", got)
	}
}

func TestVerifySessionRejectsWhenServerRefusesToken(t *testing.T) {
	f := startFakeUpn1(t, false, true)
	_, err := VerifySession(context.Background(), f.ln.Addr().String(), "peer-1", "client-1", transportTestToken)
	if !errors.Is(err, ErrHandshakeRejected) {
		t.Fatalf("error = %v, want ErrHandshakeRejected", err)
	}
}

func TestVerifySessionRecognisesLegacyServer(t *testing.T) {
	f := startFakeUpn1(t, true, false)
	_, err := VerifySession(context.Background(), f.ln.Addr().String(), "peer-1", "client-1", transportTestToken)
	if !errors.Is(err, ErrLegacyServer) {
		t.Fatalf("error = %v, want ErrLegacyServer", err)
	}
}

func TestDialUpstreamFallsBackToLegacyHeader(t *testing.T) {
	f := startFakeUpn1(t, true, false)
	p := NewLocalProxy()
	p.SetUpstream(f.ln.Addr().String(), "peer-1", "client-1", transportTestToken)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := p.dialUpstream(ctx, "example.com:80")
	if err != nil {
		t.Fatalf("dialUpstream fallback failed: %v", err)
	}
	defer conn.Close()
	// Server recorded the token-bearing attempt first, then the legacy retry.
	first := <-f.lastLine
	second := <-f.lastLine
	if !strings.Contains(first, transportTestToken) {
		t.Fatalf("first attempt should carry token, got %q", first)
	}
	if strings.Contains(second, transportTestToken) {
		t.Fatalf("legacy retry must not carry token, got %q", second)
	}
}

func TestDialUpstreamRelaysPayloadWithToken(t *testing.T) {
	f := startFakeUpn1(t, false, false)
	p := NewLocalProxy()
	p.SetUpstream(f.ln.Addr().String(), "peer-1", "client-1", transportTestToken)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := p.dialUpstream(ctx, "example.com:80")
	if err != nil {
		t.Fatalf("dialUpstream: %v", err)
	}
	defer conn.Close()
	buf := make([]byte, len("payload-example.com:80"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read payload: %v", err)
	}
	if string(buf) != "payload-example.com:80" {
		t.Fatalf("unexpected payload %q", buf)
	}
}
