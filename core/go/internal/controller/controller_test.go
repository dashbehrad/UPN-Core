package controller

import (
	"bufio"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/tunnel"
)

const ctrlTestToken = "aaaaaaaabbbbbbbbccccccccddddddddeeeeeeeeffffffff"

// fakeUpn1Server implements the subset of the UPN1 listener used by the
// controller: probe connections (closed immediately), session verification
// (target "-") and legacy-server behaviour.
type fakeUpn1Server struct {
	ln       net.Listener
	token    string
	legacy   bool
	block    chan struct{}
	mu       sync.Mutex
	sessions int
}

func startFakeUpn1(t *testing.T, token string, legacy bool) *fakeUpn1Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeUpn1Server{ln: ln, token: token, legacy: legacy}
	go s.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *fakeUpn1Server) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

func (s *fakeUpn1Server) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return // endpoint probe: no header sent
	}
	parts := strings.Fields(line)
	if s.legacy && len(parts) > 4 {
		_, _ = conn.Write([]byte("ERR invalid_header\n"))
		return
	}
	if len(parts) != 5 {
		_, _ = conn.Write([]byte("ERR dial_failed\n"))
		return
	}
	peerID, clientID, target, token := parts[1], parts[2], parts[3], parts[4]
	if peerID != "peer-test" {
		_, _ = conn.Write([]byte("ERR invalid_peer\n"))
		return
	}
	if s.legacy {
		_, _ = conn.Write([]byte("ERR dial_failed\n"))
		return
	}
	if token != s.token || clientID != "client-1" {
		_, _ = conn.Write([]byte("ERR unauthorized_client\n"))
		return
	}
	if s.block != nil {
		<-s.block
	}
	if target == "-" {
		s.mu.Lock()
		s.sessions++
		s.mu.Unlock()
		_, _ = conn.Write([]byte("OK\n"))
		return
	}
	_, _ = conn.Write([]byte("ERR dial_failed\n"))
}

func (s *fakeUpn1Server) sessionCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions
}

func testProfile(endpoint, token string) config.CanonicalProfile {
	return config.CanonicalProfile{
		AllowedTransports: []string{"quic", "tcp_tls"},
		ClientCredentials: config.ClientCredentials{ClientID: "client-1", PublicKey: "pk", AuthToken: token},
		DNSDefaults:       config.DNSDefaults{Mode: "auto"},
		ExitNodeAllowed:   true,
		MTU:               1380,
		PeerIdentity:      "peer-test",
		ProfileID:         "profile-1",
		ProfileName:       "Test",
		ProtocolVersion:   1,
		ServerEndpoints:   []string{endpoint},
	}
}

func newTestController(t *testing.T, endpoint, token string) *Controller {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	c := NewController()
	if err := c.SetTransport(TransportTCP); err != nil {
		t.Fatalf("set tcp transport: %v", err)
	}
	if _, err := c.Profiles().Import(testProfile(endpoint, token)); err != nil {
		t.Fatalf("import profile: %v", err)
	}
	return c
}

func waitForState(t *testing.T, c *Controller, want ConnectionState) StatusSnapshot {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for {
		st := c.Status()
		if st.State == want {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("state = %s (last_error=%q), want %s", st.State, st.LastError, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestConnectVerifiesSessionAndDisconnectRestores(t *testing.T) {
	srv := startFakeUpn1(t, ctrlTestToken, false)
	c := newTestController(t, srv.ln.Addr().String(), ctrlTestToken)

	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	st := waitForState(t, c, StateConnected)
	if !st.SessionVerified {
		t.Fatal("session should be verified after authenticated handshake")
	}
	if st.ActiveTransport != "upn1_tcp" {
		t.Fatalf("active_transport = %q, want upn1_tcp", st.ActiveTransport)
	}
	if st.LocalProxyAddr == "" {
		t.Fatal("local proxy address missing while connected")
	}
	if srv.sessionCount() != 1 {
		t.Fatalf("expected one verified session, got %d", srv.sessionCount())
	}

	if err := c.Disconnect(); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	st = c.Status()
	if st.State != StateDisconnected || st.LocalProxyAddr != "" || st.SessionVerified {
		t.Fatalf("unexpected state after disconnect: %+v", st)
	}
}

func TestConnectFailsWhenServerRejectsCredentials(t *testing.T) {
	srv := startFakeUpn1(t, ctrlTestToken, false)
	c := newTestController(t, srv.ln.Addr().String(), "wrong-token-wrong-token-wrong-token")

	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	st := waitForState(t, c, StateError)
	if !strings.Contains(st.LastError, "rejected client credentials") {
		t.Fatalf("last_error = %q", st.LastError)
	}
	if st.SessionVerified || st.LocalProxyAddr != "" {
		t.Fatalf("rejected session left data plane active: %+v", st)
	}
	if srv.sessionCount() != 0 {
		t.Fatal("rejected token must not establish a session")
	}
}

func TestConnectKeepsLegacyServerWorkingButUnverified(t *testing.T) {
	srv := startFakeUpn1(t, ctrlTestToken, true)
	c := newTestController(t, srv.ln.Addr().String(), ctrlTestToken)

	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	st := waitForState(t, c, StateConnected)
	if st.SessionVerified {
		t.Fatal("legacy server cannot verify the session and must not claim it did")
	}
	if err := c.Disconnect(); err != nil {
		t.Fatal(err)
	}
}

func TestCancelConnectRecoversWithoutLateStateChange(t *testing.T) {
	srv := startFakeUpn1(t, ctrlTestToken, false)
	srv.block = make(chan struct{})
	c := newTestController(t, srv.ln.Addr().String(), ctrlTestToken)

	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if err := c.Connect(""); err == nil {
		t.Fatal("second concurrent Connect must be rejected")
	}
	waitForState(t, c, StateConnecting)

	cancelDone := make(chan error, 1)
	go func() { cancelDone <- c.CancelConnect() }()

	// Release the blocked handshake after cancellation was requested.
	time.Sleep(50 * time.Millisecond)
	close(srv.block)
	select {
	case err := <-cancelDone:
		if err != nil {
			t.Fatalf("CancelConnect: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("CancelConnect did not return")
	}
	st := c.Status()
	if st.State != StateDisconnected {
		t.Fatalf("state after cancel = %s, want Disconnected", st.State)
	}
	if st.SessionVerified || st.LocalProxyAddr != "" {
		t.Fatalf("cancelled attempt left resources: %+v", st)
	}
	// Ensure the abandoned goroutine cannot flip state later.
	time.Sleep(100 * time.Millisecond)
	if got := c.Status().State; got != StateDisconnected {
		t.Fatalf("late state change after cancel: %s", got)
	}
}

func TestDisconnectDuringConnectIsSafe(t *testing.T) {
	srv := startFakeUpn1(t, ctrlTestToken, false)
	srv.block = make(chan struct{})
	c := newTestController(t, srv.ln.Addr().String(), ctrlTestToken)
	if err := c.Connect(""); err != nil {
		t.Fatal(err)
	}
	waitForState(t, c, StateConnecting)

	done := make(chan struct{})
	go func() {
		_ = c.Disconnect()
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	close(srv.block)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Disconnect blocked during connect")
	}
	if got := c.Status().State; got != StateDisconnected {
		t.Fatalf("state = %s, want Disconnected", got)
	}
}

func TestTUNModeIsRejectedInsteadOfSimulated(t *testing.T) {
	srv := startFakeUpn1(t, ctrlTestToken, false)
	c := newTestController(t, srv.ln.Addr().String(), ctrlTestToken)
	err := c.SetMode(ModeTUN)
	if !errors.Is(err, tunnel.ErrNotImplemented) {
		t.Fatalf("SetMode(TUN) error = %v, want ErrNotImplemented", err)
	}
	if c.Mode() != ModeSystemProxy {
		t.Fatalf("mode changed to %s despite rejection", c.Mode())
	}
}

func TestDefaultTransportPrefersWSSAndOrdering(t *testing.T) {
	c := NewController()
	if got := c.Transport(); got != TransportWSS {
		t.Fatalf("default transport = %q, want %q", got, TransportWSS)
	}
	if err := c.SetTransport("ws"); err != nil {
		t.Fatalf("legacy ws alias: %v", err)
	}
	if got := c.Transport(); got != TransportWSS {
		t.Fatalf("transport after ws alias = %q, want %q", got, TransportWSS)
	}
	ordered := orderEndpointsForTransport([]string{"example.com:8443", "example.com:443"}, TransportWSS)
	if len(ordered) != 2 || ordered[0] != "example.com:443" {
		t.Fatalf("ordered endpoints = %v, want 443 first", ordered)
	}
	tcpOrder := orderEndpointsForTransport([]string{"example.com:8443", "example.com:443"}, TransportTCP)
	if tcpOrder[0] != "example.com:8443" {
		t.Fatalf("tcp ordering changed: %v", tcpOrder)
	}
}
