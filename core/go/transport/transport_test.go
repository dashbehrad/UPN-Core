package transport

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

const transportTestToken = "0123456789abcdef0123456789abcdef0123456789abcdef"

func newTestCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "upn.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"upn.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := CertPin(leaf)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, pin
}

// fakeUpn1 is a TLS-only UPN1 server that enforces the bound client token the
// same way upnd does.
type fakeUpn1 struct {
	ln       net.Listener
	pin      string
	reject   bool
	lastLine chan string
}

func startFakeUpn1(t *testing.T, reject bool) *fakeUpn1 {
	t.Helper()
	cert, pin := newTestCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeUpn1{ln: ln, pin: pin, reject: reject, lastLine: make(chan string, 16)}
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
	if len(parts) != 5 || parts[0] != "UPN1" || parts[1] != "peer-1" || parts[2] != "client-1" || parts[4] != transportTestToken {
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
	f := startFakeUpn1(t, false)
	rtt, err := VerifySession(context.Background(), f.ln.Addr().String(), "peer-1", "client-1", transportTestToken, "tcp", f.pin)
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
	f := startFakeUpn1(t, true)
	_, err := VerifySession(context.Background(), f.ln.Addr().String(), "peer-1", "client-1", transportTestToken, "tcp", f.pin)
	if !errors.Is(err, ErrHandshakeRejected) {
		t.Fatalf("error = %v, want ErrHandshakeRejected", err)
	}
}

func TestVerifySessionRejectsPinMismatch(t *testing.T) {
	f := startFakeUpn1(t, false)
	_, otherPin := newTestCert(t)
	_, err := VerifySession(context.Background(), f.ln.Addr().String(), "peer-1", "client-1", transportTestToken, "tcp", otherPin)
	if !errors.Is(err, ErrServerPinMismatch) {
		t.Fatalf("error = %v, want ErrServerPinMismatch", err)
	}
	select {
	case line := <-f.lastLine:
		t.Fatalf("token must not be sent to a server with the wrong key, got %q", line)
	default:
	}
}

func TestVerifySessionRequiresPin(t *testing.T) {
	f := startFakeUpn1(t, false)
	_, err := VerifySession(context.Background(), f.ln.Addr().String(), "peer-1", "client-1", transportTestToken, "tcp", "")
	if !errors.Is(err, ErrServerPinMissing) {
		t.Fatalf("error = %v, want ErrServerPinMissing", err)
	}
}

func TestDialUpstreamRelaysPayloadWithToken(t *testing.T) {
	f := startFakeUpn1(t, false)
	p := NewLocalProxy()
	p.SetTransportMode("tcp")
	p.SetUpstream(f.ln.Addr().String(), "peer-1", "client-1", transportTestToken, f.pin)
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

func TestDialUpstreamNeverDropsTokenOnRejection(t *testing.T) {
	f := startFakeUpn1(t, true)
	p := NewLocalProxy()
	p.SetTransportMode("tcp")
	p.SetUpstream(f.ln.Addr().String(), "peer-1", "client-1", transportTestToken, f.pin)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := p.dialUpstream(ctx, "example.com:80")
	if !errors.Is(err, ErrHandshakeRejected) {
		t.Fatalf("error = %v, want ErrHandshakeRejected", err)
	}
	// The pooled dial may retry once on a fresh socket, but every attempt must
	// carry the token; there is no unauthenticated legacy fallback.
	for {
		select {
		case line := <-f.lastLine:
			if !strings.Contains(line, transportTestToken) {
				t.Fatalf("retry dropped the token: %q", line)
			}
		default:
			return
		}
	}
}

func TestDialUpstreamFailsClosedWithoutPin(t *testing.T) {
	f := startFakeUpn1(t, false)
	p := NewLocalProxy()
	p.SetTransportMode("tcp")
	p.SetUpstream(f.ln.Addr().String(), "peer-1", "client-1", transportTestToken, "")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := p.dialUpstream(ctx, "example.com:80"); !errors.Is(err, ErrServerPinMissing) {
		t.Fatalf("error = %v, want ErrServerPinMissing", err)
	}
}
