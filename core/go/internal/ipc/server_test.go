package ipc

import (
	"bufio"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/controller"
)

func TestIPCAuthAndOperations(t *testing.T) {
	// Keep the profile store hermetic: a profile left in the real user config
	// directory would make the v2 import below hit the identity-change guard.
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	sock := filepath.Join(dir, "upn.sock")
	ctrl := controller.NewController()
	srv := NewServer(ctrl, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "1.0-test")

	go func() {
		_ = srv.ListenAndServeUnix(sock)
	}()
	defer srv.Close()

	var conn net.Conn
	var err error
	for i := 0; i < 20; i++ {
		conn, err = net.Dial("unix", sock)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("failed to dial unix socket: %v", err)
	}
	defer conn.Close()

	enc := json.NewEncoder(conn)
	scanner := bufio.NewScanner(conn)

	// 1. Reject unauthenticated request
	_ = enc.Encode(Request{
		RequestID:       "1",
		ProtocolVersion: ProtocolVersion,
		AuthToken:       "wrong-token",
		Operation:       "get_status",
	})
	if !scanner.Scan() {
		t.Fatal("expected response")
	}
	var resp Response
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Success || resp.Error == nil || resp.Error.Code != "PermissionDenied" {
		t.Fatalf("expected PermissionDenied, got %+v", resp)
	}

	// 2. Authenticated get_core_version
	_ = enc.Encode(Request{
		RequestID:       "2",
		ProtocolVersion: ProtocolVersion,
		AuthToken:       "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Operation:       "get_core_version",
	})
	if !scanner.Scan() {
		t.Fatal("expected response")
	}
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Success {
		t.Fatalf("expected success, got %+v", resp.Error)
	}

	// 3. A upn://v1 profile is refused with the reissue message; a upn://v2 URI
	// is imported.
	v1 := config.CanonicalProfile{
		AllowedTransports: []string{"wss"},
		ClientCredentials: config.ClientCredentials{ClientID: "c1", AuthToken: "at1"},
		MTU:               1380,
		ProfileID:         "p-v1",
		ProfileName:       "Old Profile",
		ProtocolVersion:   1,
		ServerEndpoints:   []string{"127.0.0.1:8443"},
		VPNAddresses:      config.VPNAddresses{IPv4CIDR: "10.88.0.2/24"},
	}
	payload, _ := json.Marshal(map[string]any{"profile": v1})
	_ = enc.Encode(Request{
		RequestID:       "3",
		ProtocolVersion: ProtocolVersion,
		AuthToken:       "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Operation:       "import_profile",
		Payload:         payload,
	})
	if !scanner.Scan() {
		t.Fatal("expected response")
	}
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Success || resp.Error == nil || resp.Error.Code != "InvalidConfiguration" {
		t.Fatalf("v1 import response: %+v", resp)
	}
	if !strings.Contains(resp.Error.Detail, "reissue") || !strings.Contains(resp.Error.Detail, "upn://v2") {
		t.Fatalf("v1 rejection detail = %q, want a reissue hint", resp.Error.Detail)
	}

	uri, id := v2URI(t, "server-test-pass")
	payload, _ = json.Marshal(map[string]string{"uri": uri, "password": "server-test-pass"})
	_ = enc.Encode(Request{
		RequestID:       "4",
		ProtocolVersion: ProtocolVersion,
		AuthToken:       "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Operation:       "import_profile",
		Payload:         payload,
	})
	if !scanner.Scan() {
		t.Fatal("expected response")
	}
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Success {
		t.Fatalf("import_profile(v2) failed: %+v", resp.Error)
	}
	if res, _ := json.Marshal(resp.Result); !strings.Contains(string(res), id) {
		t.Fatalf("import_profile result %s does not contain profile id %s", res, id)
	}
}
