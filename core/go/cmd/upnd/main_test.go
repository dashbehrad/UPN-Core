package main

import (
	"bufio"
	"crypto/sha256"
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

func TestAuthorizedClientTokenBinding(t *testing.T) {
	path := writeClients(t, []clientRecord{
		{ClientID: "legacy-client"},
		{ClientID: "bound-client", AuthTokenSHA256: sha256Hex(testToken)},
		{ClientID: "revoked-client", AuthTokenSHA256: sha256Hex(testToken), Revoked: true},
	})
	cases := []struct {
		name, id, token string
		want            bool
	}{
		{"legacy record without hash keeps working", "legacy-client", "", true},
		{"legacy record with token also accepted", "legacy-client", testToken, true},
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
			if got := authorized(path, tc.id, tc.token); got != tc.want {
				t.Fatalf("authorized(%q, %q) = %v, want %v", tc.id, tc.token, got, tc.want)
			}
		})
	}
}

func TestAuthorizedClientMissingFileDenies(t *testing.T) {
	if authorized(filepath.Join(t.TempDir(), "missing.json"), "client", testToken) {
		t.Fatal("missing clients.json must deny access")
	}
}

func errRawUnavailable() (*servervpn.RawServer, error) {
	return nil, errors.New("raw unavailable")
}

// handshake sends a tunnel header over an in-memory connection and returns the
// first response line.
func handshake(t *testing.T, header string, clientsPath string, policy netpolicy.Policy, wantOK bool) net.Conn {
	t.Helper()
	clientSide, serverSide := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleServerTunnelConn(serverSide, "peer-test", clientsPath, errRawUnavailable, policy)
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
	policy := netpolicy.StrictPolicy()

	// Legacy 3-field header for a token-bound enrollment is rejected before any
	// tunnel address is reserved.
	clientSide, serverSide := net.Pipe()
	go handleServerTunnelConn(serverSide, "peer-test", path, errRawUnavailable, policy)
	_ = clientSide.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(clientSide, "UPN2 peer-test bound-client\n")
	line, _ := bufio.NewReader(clientSide).ReadString('\n')
	if !strings.HasPrefix(line, "ERR unauthorized_client") {
		t.Fatalf("expected unauthorized_client, got %q", strings.TrimSpace(line))
	}
	_ = clientSide.Close()

	// Wrong token rejected.
	clientSide, serverSide = net.Pipe()
	go handleServerTunnelConn(serverSide, "peer-test", path, errRawUnavailable, policy)
	_ = clientSide.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(clientSide, "UPN2 peer-test bound-client deadbeefdeadbeefdeadbeefdeadbeef\n")
	line, _ = bufio.NewReader(clientSide).ReadString('\n')
	if !strings.HasPrefix(line, "ERR unauthorized_client") {
		t.Fatalf("expected unauthorized_client for wrong token, got %q", strings.TrimSpace(line))
	}
	_ = clientSide.Close()

	// Correct token passes authorization and reaches tunnel setup (which reports
	// tunnel_unavailable in this test).
	clientSide, serverSide = net.Pipe()
	go handleServerTunnelConn(serverSide, "peer-test", path, errRawUnavailable, policy)
	_ = clientSide.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(clientSide, "UPN2 peer-test bound-client "+testToken+"\n")
	line, _ = bufio.NewReader(clientSide).ReadString('\n')
	if !strings.HasPrefix(line, "ERR tunnel_unavailable") {
		t.Fatalf("expected tunnel_unavailable after auth, got %q", strings.TrimSpace(line))
	}
	_ = clientSide.Close()
}

func TestUPN1DestinationPolicy(t *testing.T) {
	path := writeClients(t, []clientRecord{
		{ClientID: "bound-client", AuthTokenSHA256: sha256Hex(testToken)},
	})
	policy := netpolicy.StrictPolicy()
	clientSide, serverSide := net.Pipe()
	go handleServerTunnelConn(serverSide, "peer-test", path, errRawUnavailable, policy)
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
	client := handshake(t, "UPN1 peer-test bound-client "+echo.Addr().String()+" "+testToken, path, policy, true)
	defer client.Close()
	if _, err := io.WriteString(client, "ping-through-tunnel"); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	buf := make([]byte, len("ping-through-tunnel"))
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatalf("read relayed payload: %v", err)
	}
	if string(buf) != "ping-through-tunnel" {
		t.Fatalf("unexpected relayed payload %q", buf)
	}
}

func TestUPN1LegacyHeaderCompatibleWithLegacyEnrollment(t *testing.T) {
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
		conn.Close()
	}()

	path := writeClients(t, []clientRecord{{ClientID: "legacy-client"}})
	policy, _ := netpolicy.New(true, nil)
	client := handshake(t, "UPN1 peer-test legacy-client "+echo.Addr().String(), path, policy, true)
	client.Close()
}

func TestUPN1RejectsWrongTokenAndBadTargets(t *testing.T) {
	path := writeClients(t, []clientRecord{
		{ClientID: "bound-client", AuthTokenSHA256: sha256Hex(testToken)},
	})
	policy, _ := netpolicy.New(true, nil)
	for _, header := range []string{
		"UPN1 peer-test bound-client 1.1.1.1:443 deadbeefdeadbeefdeadbeefdeadbeef",
		"UPN1 peer-other bound-client 1.1.1.1:443 " + testToken,
		"UPN1 peer-test bound-client 1.1.1.1:99999 " + testToken,
		"UPN1 peer-test bound-client 1.1.1.1 " + testToken,
		"UPN2 peer-test bound-client extra " + testToken,
	} {
		clientSide, serverSide := net.Pipe()
		go handleServerTunnelConn(serverSide, "peer-test", path, errRawUnavailable, policy)
		_ = clientSide.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(clientSide, header+"\n")
		line, _ := bufio.NewReader(clientSide).ReadString('\n')
		if strings.HasPrefix(line, "OK") {
			t.Fatalf("header %q unexpectedly succeeded", header)
		}
		_ = clientSide.Close()
	}
}
