package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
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
	"github.com/upn-network/upn/core/go/transport"
)

const testToken = "0123456789abcdef0123456789abcdef0123456789abcdef"

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func writeClients(t *testing.T, recs []clientRecord) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "clients.json")
	raw, err := json.Marshal(recs)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestClientStoreAuthorization(t *testing.T) {
	path := writeClients(t, []clientRecord{
		{ClientID: "legacy-client"},
		{ClientID: "bound-client", AuthTokenSHA256: sha256Hex(testToken)},
		{ClientID: "revoked-client", AuthTokenSHA256: sha256Hex(testToken), Revoked: true},
	})
	store := newClientStore(path)
	cases := []struct {
		name, id, token string
		want            bool
	}{
		{"record without token hash is rejected", "legacy-client", "", false},
		{"record without token hash rejects any token", "legacy-client", testToken, false},
		{"bound record requires token", "bound-client", "", false},
		{"bound record rejects wrong token", "bound-client", sha256Hex("other"), false},
		{"bound record rejects malformed token", "bound-client", "not-hex", false},
		{"bound record accepts matching token", "bound-client", testToken, true},
		{"revoked record rejected even with token", "revoked-client", testToken, false},
		{"unknown client rejected", "ghost", testToken, false},
		{"empty client rejected", "", testToken, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := store.authorized(tc.id, tc.token); got != tc.want {
				t.Fatalf("authorized(%q, %q) = %v, want %v", tc.id, tc.token, got, tc.want)
			}
		})
	}
}

func TestClientStoreMissingFileDenies(t *testing.T) {
	store := newClientStore(filepath.Join(t.TempDir(), "missing.json"))
	if store.authorized("client", testToken) {
		t.Fatal("missing clients.json must deny access")
	}
}

func TestClientStoreReloadsWhenClientsChange(t *testing.T) {
	path := writeClients(t, []clientRecord{
		{ClientID: "client-a", AuthTokenSHA256: sha256Hex(testToken)},
	})
	store := newClientStore(path)
	if store.authorized("client-b", testToken) {
		t.Fatal("unknown client must be rejected before it is enrolled")
	}
	recs := []clientRecord{
		{ClientID: "client-a", AuthTokenSHA256: sha256Hex(testToken)},
		{ClientID: "client-b", AuthTokenSHA256: sha256Hex(testToken)},
	}
	raw, err := json.Marshal(recs)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if !store.authorized("client-b", testToken) {
		t.Fatal("newly enrolled client must be accepted without restarting upnd")
	}
}

func errRawUnavailable() (*servervpn.RawServer, error) {
	return nil, errors.New("raw unavailable")
}

func newTestRuntime(clientsPath string, policy netpolicy.Policy) *tunnelRuntime {
	return &tunnelRuntime{
		expectedPeerID: "peer-test",
		clients:        newClientStore(clientsPath),
		getRaw:         errRawUnavailable,
		policy:         policy,
		allowRaw:       true,
	}
}

// handshake sends a tunnel header over an in-memory connection and returns the
// first response line.
func handshake(t *testing.T, header string, rt *tunnelRuntime, wantOK bool) net.Conn {
	t.Helper()
	clientSide, serverSide := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.handleTunnelConn(serverSide, "127.0.0.1")
	}()
	_ = clientSide.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(clientSide, header+"\n"); err != nil {
		t.Fatalf("write header: %v", err)
	}
	line, err := bufio.NewReader(clientSide).ReadString('\n')
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if wantOK != strings.HasPrefix(line, "OK") {
		t.Fatalf("header %q: response %q, wantOK=%v", strings.TrimSpace(header), strings.TrimSpace(line), wantOK)
	}
	if !wantOK {
		_ = clientSide.Close()
		<-done
		return nil
	}
	return clientSide
}

func TestUPN2HandshakeRequiresBoundToken(t *testing.T) {
	path := writeClients(t, []clientRecord{
		{ClientID: "bound-client", AuthTokenSHA256: sha256Hex(testToken)},
	})
	rt := newTestRuntime(path, netpolicy.StrictPolicy())

	// A token-less header for a token-bound enrollment is rejected before any
	// tunnel address is reserved.
	clientSide, serverSide := net.Pipe()
	go rt.handleTunnelConn(serverSide, "127.0.0.1")
	_ = clientSide.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(clientSide, "UPN2 peer-test bound-client\n")
	line, _ := bufio.NewReader(clientSide).ReadString('\n')
	if !strings.HasPrefix(line, "ERR unauthorized_client") {
		t.Fatalf("expected unauthorized_client, got %q", strings.TrimSpace(line))
	}
	_ = clientSide.Close()

	// Wrong token rejected.
	clientSide, serverSide = net.Pipe()
	go rt.handleTunnelConn(serverSide, "127.0.0.1")
	_ = clientSide.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(clientSide, "UPN2 peer-test bound-client deadbeefdeadbeefdeadbeefdeadbeef\n")
	line, _ = bufio.NewReader(clientSide).ReadString('\n')
	if !strings.HasPrefix(line, "ERR unauthorized_client") {
		t.Fatalf("expected unauthorized_client for wrong token, got %q", strings.TrimSpace(line))
	}
	_ = clientSide.Close()

	// Wrong peer id gets the same uniform rejection.
	clientSide, serverSide = net.Pipe()
	go rt.handleTunnelConn(serverSide, "127.0.0.1")
	_ = clientSide.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(clientSide, "UPN2 other-peer bound-client "+testToken+"\n")
	line, _ = bufio.NewReader(clientSide).ReadString('\n')
	if !strings.HasPrefix(line, "ERR unauthorized_client") {
		t.Fatalf("expected uniform unauthorized_client for wrong peer, got %q", strings.TrimSpace(line))
	}
	_ = clientSide.Close()

	// Correct token passes authorization and reaches tunnel setup (which reports
	// tunnel_unavailable in this test).
	clientSide, serverSide = net.Pipe()
	go rt.handleTunnelConn(serverSide, "127.0.0.1")
	_ = clientSide.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(clientSide, "UPN2 peer-test bound-client "+testToken+"\n")
	line, _ = bufio.NewReader(clientSide).ReadString('\n')
	if !strings.HasPrefix(line, "ERR tunnel_unavailable") {
		t.Fatalf("expected tunnel_unavailable after auth, got %q", strings.TrimSpace(line))
	}
	_ = clientSide.Close()
}

func TestUPN1RejectsLegacyTokenlessHeader(t *testing.T) {
	path := writeClients(t, []clientRecord{
		{ClientID: "bound-client", AuthTokenSHA256: sha256Hex(testToken)},
	})
	rt := newTestRuntime(path, netpolicy.StrictPolicy())
	handshake(t, "UPN1 peer-test bound-client example.com:80", rt, false)
	handshake(t, "UPN1 peer-test bound-client -", rt, false)
}

func TestUPN1DestinationPolicy(t *testing.T) {
	path := writeClients(t, []clientRecord{
		{ClientID: "bound-client", AuthTokenSHA256: sha256Hex(testToken)},
	})
	rt := newTestRuntime(path, netpolicy.StrictPolicy())
	clientSide, serverSide := net.Pipe()
	go rt.handleTunnelConn(serverSide, "127.0.0.1")
	_ = clientSide.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(clientSide, "UPN1 peer-test bound-client 127.0.0.1:80 "+testToken+"\n")
	line, _ := bufio.NewReader(clientSide).ReadString('\n')
	if !strings.HasPrefix(line, "ERR destination_denied") {
		t.Fatalf("loopback target must be denied, got %q", strings.TrimSpace(line))
	}
	_ = clientSide.Close()
}

func TestUPN1ForwardsForAuthorizedTokenWhenAllowed(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		conn, err := echo.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()
	path := writeClients(t, []clientRecord{
		{ClientID: "bound-client", AuthTokenSHA256: sha256Hex(testToken)},
	})
	// Explicitly allow the loopback test destination, mirroring an operator
	// allowlisting an internal host.
	policy, err := netpolicy.New(false, []string{"127.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	rt := newTestRuntime(path, policy)
	client := handshake(t, "UPN1 peer-test bound-client "+echo.Addr().String()+" "+testToken, rt, true)
	defer client.Close()
	if _, err := io.WriteString(client, "ping-through-tunnel"); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	buf := make([]byte, len("ping-through-tunnel"))
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatalf("read relayed payload: %v", err)
	}
	if string(buf) != "ping-through-tunnel" {
		t.Fatalf("relayed payload = %q", buf)
	}
}

func TestUPN1ControlTargetConfirmsSession(t *testing.T) {
	path := writeClients(t, []clientRecord{
		{ClientID: "bound-client", AuthTokenSHA256: sha256Hex(testToken)},
	})
	rt := newTestRuntime(path, netpolicy.StrictPolicy())
	client := handshake(t, "UPN1 peer-test bound-client - "+testToken, rt, true)
	defer client.Close()
}

func TestTunnelRejectsOversizedHeader(t *testing.T) {
	path := writeClients(t, []clientRecord{
		{ClientID: "bound-client", AuthTokenSHA256: sha256Hex(testToken)},
	})
	rt := newTestRuntime(path, netpolicy.StrictPolicy())
	clientSide, serverSide := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.handleTunnelConn(serverSide, "127.0.0.1")
	}()
	_ = clientSide.SetDeadline(time.Now().Add(2 * time.Second))
	go func() {
		_, _ = io.WriteString(clientSide, "UPN1 peer-test bound-client "+strings.Repeat("a", 5000)+"\n")
	}()
	// The server must close without answering an oversized line.
	buf := make([]byte, 16)
	n, _ := clientSide.Read(buf)
	if n != 0 {
		t.Fatalf("server answered oversized header with %q", buf[:n])
	}
	_ = clientSide.Close()
	<-done
}

func TestMaxPeersRejectsExtraClients(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		conn, err := echo.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()
	path := writeClients(t, []clientRecord{
		{ClientID: "bound-client", AuthTokenSHA256: sha256Hex(testToken)},
	})
	policy, err := netpolicy.New(false, []string{"127.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	rt := newTestRuntime(path, policy)
	rt.peers = make(chan struct{}, 1)
	// First client holds the only slot while its relayed connection stays open.
	first := handshake(t, "UPN1 peer-test bound-client "+echo.Addr().String()+" "+testToken, rt, true)
	defer first.Close()
	// Second client must be refused with server_busy rather than the uniform
	// unauthorized response.
	clientSide, serverSide := net.Pipe()
	go rt.handleTunnelConn(serverSide, "127.0.0.1")
	_ = clientSide.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(clientSide, "UPN1 peer-test bound-client - "+testToken+"\n")
	line, err := bufio.NewReader(clientSide).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "ERR server_busy") {
		t.Fatalf("second client reply = %q err=%v, want ERR server_busy", strings.TrimSpace(line), err)
	}
	_ = clientSide.Close()
}

func TestIPLimiterBoundsBurstAndRefills(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newIPLimiter(60, 3)
	l.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if !l.allow("192.0.2.10") {
			t.Fatalf("attempt %d should be allowed", i)
		}
	}
	if l.allow("192.0.2.10") {
		t.Fatal("fourth immediate attempt should be limited")
	}
	if !l.allow("192.0.2.11") {
		t.Fatal("a different IP must have its own bucket")
	}
	now = now.Add(time.Second)
	if !l.allow("192.0.2.10") {
		t.Fatal("one token should refill after a second at 60/min")
	}
}

func TestPublicDNSResolverRejectsUnsafeAddresses(t *testing.T) {
	good := []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"}
	for _, s := range good {
		if _, ok := publicDNSResolver(s); !ok {
			t.Fatalf("%q should be accepted", s)
		}
	}
	bad := []string{"", "127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "169.254.1.1", "::1", "fe80::1", "0.0.0.0", "not-an-ip"}
	for _, s := range bad {
		if got, ok := publicDNSResolver(s); ok {
			t.Fatalf("%q should be rejected, got %q", s, got)
		}
	}
	if got := serverDNSResolver([]string{"127.0.0.1", "10.0.0.1"}); got != "1.1.1.1" {
		t.Fatalf("fallback DNS = %q, want 1.1.1.1", got)
	}
	if got := serverDNSResolver([]string{"127.0.0.1", "9.9.9.9"}); got != "9.9.9.9" {
		t.Fatalf("DNS = %q, want first usable resolver 9.9.9.9", got)
	}
}

func TestUsableDNSResolversForInTunnelProxy(t *testing.T) {
	// Empty or unusable configuration falls back to two public resolvers so a
	// single dead upstream cannot break DNS for every client.
	if got := usableDNSResolvers(nil); len(got) != 2 || got[0] != "1.1.1.1" || got[1] != "9.9.9.9" {
		t.Fatalf("default upstreams = %v, want [1.1.1.1 9.9.9.9]", got)
	}
	if got := usableDNSResolvers([]string{"127.0.0.1", "10.0.0.1"}); len(got) != 2 || got[0] != "1.1.1.1" || got[1] != "9.9.9.9" {
		t.Fatalf("unusable upstreams = %v, want public fallbacks", got)
	}
	// A single configured resolver keeps its priority and gets one fallback.
	if got := usableDNSResolvers([]string{"8.8.8.8"}); len(got) != 2 || got[0] != "8.8.8.8" || got[1] != "1.1.1.1" {
		t.Fatalf("single upstream = %v, want [8.8.8.8 1.1.1.1]", got)
	}
	// Duplicates and unusable entries are dropped; order is preserved.
	got := usableDNSResolvers([]string{"9.9.9.9", "127.0.0.1", "9.9.9.9", "8.8.4.4"})
	if len(got) != 2 || got[0] != "9.9.9.9" || got[1] != "8.8.4.4" {
		t.Fatalf("configured upstreams = %v, want [9.9.9.9 8.8.4.4]", got)
	}
}

func TestServerTLSConfigPersistsCertificateAndPin(t *testing.T) {
	dir := t.TempDir()
	cfg := serverFileConfig{
		Domain:      "upn.test",
		TLSCertPath: filepath.Join(dir, "fullchain.pem"),
		TLSKeyPath:  filepath.Join(dir, "privkey.pem"),
	}
	first, err := serverTLSConfig(cfg)
	if err != nil {
		t.Fatalf("first serverTLSConfig: %v", err)
	}
	second, err := serverTLSConfig(cfg)
	if err != nil {
		t.Fatalf("second serverTLSConfig: %v", err)
	}
	if len(first.Certificates) != 1 || len(second.Certificates) != 1 {
		t.Fatal("expected one server certificate")
	}
	firstDER := first.Certificates[0].Certificate[0]
	secondDER := second.Certificates[0].Certificate[0]
	if string(firstDER) != string(secondDER) {
		t.Fatal("server certificate must be reused across restarts, not regenerated")
	}
	leaf, err := x509.ParseCertificate(firstDER)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := transport.CertPin(leaf)
	if err != nil {
		t.Fatal(err)
	}
	pinRaw, err := os.ReadFile(filepath.Join(dir, "server.pin"))
	if err != nil {
		t.Fatalf("server.pin not written: %v", err)
	}
	if strings.TrimSpace(string(pinRaw)) != pin {
		t.Fatalf("server.pin = %q, want %q", strings.TrimSpace(string(pinRaw)), pin)
	}
	keyInfo, err := os.Stat(cfg.TLSKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := keyInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("private key mode = %o, want 600", perm)
	}
}

func TestServerTLSConfigRejectsBrokenCertificatePair(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "fullchain.pem")
	if err := os.WriteFile(certPath, []byte("not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := serverFileConfig{
		TLSCertPath: certPath,
		TLSKeyPath:  filepath.Join(dir, "privkey.pem"),
	}
	if _, err := serverTLSConfig(cfg); err == nil {
		t.Fatal("broken certificate files must fail closed, not silently regenerate")
	}
}

func TestHandleAcceptedRejectsPlaintext(t *testing.T) {
	path := writeClients(t, []clientRecord{
		{ClientID: "bound-client", AuthTokenSHA256: sha256Hex(testToken)},
	})
	rt := newTestRuntime(path, netpolicy.StrictPolicy())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go serveTunnelListener(ln, rt, &tls.Config{MinVersion: tls.VersionTLS12})
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "UPN1 peer-test bound-client - "+testToken+"\n")
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 16)
	n, err := conn.Read(buf)
	if n != 0 || err == nil {
		t.Fatalf("plaintext tunnel must be rejected, read %q err=%v", buf[:n], err)
	}
}

func TestHandleAcceptedRawOverTLS(t *testing.T) {
	path := writeClients(t, []clientRecord{
		{ClientID: "bound-client", AuthTokenSHA256: sha256Hex(testToken)},
	})
	dir := t.TempDir()
	tlsCfg, err := serverTLSConfig(serverFileConfig{
		Domain:      "upn.test",
		TLSCertPath: filepath.Join(dir, "fullchain.pem"),
		TLSKeyPath:  filepath.Join(dir, "privkey.pem"),
	})
	if err != nil {
		t.Fatal(err)
	}
	rt := newTestRuntime(path, netpolicy.StrictPolicy())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go serveTunnelListener(ln, rt, tlsCfg)

	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("TLS dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, "UPN1 peer-test bound-client - "+testToken+"\n"); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "OK" {
		t.Fatalf("raw TLS reply = %q err=%v", line, err)
	}
}
