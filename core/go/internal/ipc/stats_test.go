package ipc

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/controller"
)

const ipcTestToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type ipcClient struct {
	t   *testing.T
	enc *json.Encoder
	sc  *bufio.Scanner
	n   int
}

func newIPCClient(t *testing.T) (*ipcClient, *controller.Controller) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	sock := filepath.Join(t.TempDir(), "upn.sock")
	ctrl := controller.NewController()
	srv := NewServer(ctrl, ipcTestToken, "1.0")
	go func() { _ = srv.ListenAndServeUnix(sock) }()
	t.Cleanup(func() { _ = srv.Close() })
	var conn net.Conn
	var err error
	for i := 0; i < 50; i++ {
		conn, err = net.Dial("unix", sock)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("dial ipc: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &ipcClient{t: t, enc: json.NewEncoder(conn), sc: bufio.NewScanner(conn)}, ctrl
}

func (c *ipcClient) do(op string, payload any) Response {
	c.t.Helper()
	c.n++
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			c.t.Fatal(err)
		}
		raw = b
	}
	if err := c.enc.Encode(Request{
		RequestID:       "req",
		ProtocolVersion: ProtocolVersion,
		AuthToken:       ipcTestToken,
		Operation:       op,
		Payload:         raw,
	}); err != nil {
		c.t.Fatalf("%s: encode: %v", op, err)
	}
	if !c.sc.Scan() {
		c.t.Fatalf("%s: no response", op)
	}
	var resp Response
	if err := json.Unmarshal(c.sc.Bytes(), &resp); err != nil {
		c.t.Fatalf("%s: decode: %v", op, err)
	}
	return resp
}

func (c *ipcClient) doOK(op string, payload any, out any) {
	c.t.Helper()
	resp := c.do(op, payload)
	if !resp.Success {
		c.t.Fatalf("%s failed: %+v", op, resp.Error)
	}
	if out != nil {
		b, _ := json.Marshal(resp.Result)
		if err := json.Unmarshal(b, out); err != nil {
			c.t.Fatalf("%s: decode result: %v (%s)", op, err, b)
		}
	}
}

func v2URI(t *testing.T, password string) (string, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	payload := config.V2ProfilePayload{
		ProtocolVersion:   config.ProtocolVersionV2,
		ProfileID:         "ipc-v2",
		ProfileName:       "IPC v2",
		IssuedAt:          now.Add(-time.Hour).Unix(),
		ExpiresAt:         now.Add(24 * time.Hour).Unix(),
		ServerEndpoints:   []config.WebRTCEndpoint{{Transport: config.V2TransportDirect, Address: "203.0.113.5", Port: 3478, DTLSFingerprint: "sha-256:" + strings.Repeat("ab:", 31) + "ab"}},
		ClientCredentials: config.V2ClientCredentials{ClientID: "alice", AuthToken: strings.Repeat("cd", 24)},
		MTU:               1100,
		RoutingPolicy:     config.RoutingPolicy{FullTunnel: true},
		DNSDefaults:       config.DNSDefaults{Mode: "auto"},
		VPNAddresses:      config.VPNAddresses{IPv4CIDR: "10.88.0.0/24"},
	}
	if err := config.SignV2Profile(&payload, priv); err != nil {
		t.Fatal(err)
	}
	salt := make([]byte, 16)
	nonce := make([]byte, 24)
	uri, err := config.EncryptProfileV2WithParams(payload, password, 16384, 1, 1, salt, nonce)
	if err != nil {
		t.Fatal(err)
	}
	return uri, payload.ProfileID
}

// TestIPCGetStatsAndV2Import covers the M3 IPC changes: get_stats exists and
// reports the controller state and transport; import_profile accepts a
// upn://v2 URI (password-protected); the removed set_transport/set_dpi_vector
// operations are rejected as unknown.
func TestIPCGetStatsAndV2Import(t *testing.T) {
	c, _ := newIPCClient(t)

	var stats controller.StatsSnapshot
	c.doOK("get_stats", nil, &stats)
	if stats.State != controller.StateDisconnected {
		t.Fatalf("initial stats state = %q", stats.State)
	}
	if stats.Session != nil {
		t.Fatalf("session counters present while disconnected: %+v", stats.Session)
	}

	// Raw JSON shape: the fields get_stats must expose.
	resp := c.do("get_stats", nil)
	b, _ := json.Marshal(resp.Result)
	for _, key := range []string{`"state"`, `"transport"`, `"reconnects"`, `"has_resume_token"`, `"proxy_rx_bytes"`, `"proxy_tx_bytes"`} {
		if !strings.Contains(string(b), key) {
			t.Fatalf("get_stats JSON missing %s: %s", key, b)
		}
	}

	// Transport selection is gone: WebRTC is the only transport. set_transport
	// and set_dpi_vector are unknown operations, and status always reports
	// transport "webrtc".
	var st controller.StatusSnapshot
	c.doOK("get_stats", nil, &st)
	if st.Transport != "webrtc" {
		t.Fatalf("transport = %q, want webrtc", st.Transport)
	}
	if got := c.do("set_transport", map[string]string{"transport": "webrtc"}); got.Success ||
		got.Error == nil || got.Error.Code != "InvalidRequest" || !strings.Contains(got.Error.Detail, "unknown operation") {
		t.Fatalf("set_transport response: %+v", got)
	}
	if got := c.do("set_dpi_vector", map[string]string{"vector": "chrome"}); got.Success ||
		got.Error == nil || got.Error.Code != "InvalidRequest" {
		t.Fatalf("set_dpi_vector response: %+v", got)
	}
	// import_profile with a upn://v2 URI.
	uri, id := v2URI(t, "ipc-pass")
	var sum struct {
		ProfileID         string   `json:"profile_id"`
		ProfileFormat     uint32   `json:"profile_format"`
		AllowedTransports []string `json:"allowed_transports"`
		ServerEndpoints   []string `json:"server_endpoints"`
	}
	c.doOK("import_profile", map[string]string{"uri": uri, "password": "ipc-pass"}, &sum)
	if sum.ProfileID != id || sum.ProfileFormat != 2 {
		t.Fatalf("imported summary: %+v", sum)
	}
	if len(sum.AllowedTransports) != 1 || sum.AllowedTransports[0] != "webrtc" {
		t.Fatalf("allowed transports = %v", sum.AllowedTransports)
	}
	if len(sum.ServerEndpoints) != 1 || sum.ServerEndpoints[0] != "203.0.113.5:3478" {
		t.Fatalf("endpoints = %v", sum.ServerEndpoints)
	}

	var list []struct {
		ProfileID     string `json:"profile_id"`
		ProfileFormat uint32 `json:"profile_format"`
	}
	c.doOK("list_profiles", nil, &list)
	if len(list) != 1 || list[0].ProfileID != id || list[0].ProfileFormat != 2 {
		t.Fatalf("list_profiles = %+v", list)
	}

	// Wrong password is rejected as InvalidConfiguration.
	bad := c.do("import_profile", map[string]string{"uri": uri, "password": "nope"})
	if bad.Success || bad.Error == nil || bad.Error.Code != "InvalidConfiguration" {
		t.Fatalf("wrong password response: %+v", bad)
	}
}
