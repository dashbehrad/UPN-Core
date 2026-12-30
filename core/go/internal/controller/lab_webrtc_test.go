package controller

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/webrtc"
)

// TestLabDaemonWebRTC is the M3 end-to-end check against a real upnd running
// the WebRTC listener (the local lab daemon). It is skipped unless the lab
// environment is provided:
//
//	UPN_WEBRTC_LAB_PORT=3478
//	UPN_WEBRTC_LAB_ADDR=127.0.0.1          (optional, default 127.0.0.1)
//	UPN_WEBRTC_LAB_FP="sha-256 29:7C:..."   (the daemon's webrtc.pin)
//	UPN_WEBRTC_LAB_CLIENT=lab-client       (optional)
//	UPN_WEBRTC_LAB_TOKEN=<48 hex>
//	UPN_WEBRTC_LAB_HTTP=127.0.0.1:18080    (a target reachable from the daemon)
//	UPN_WEBRTC_LAB_PATH=/blob32m.bin       (optional)
//	UPN_WEBRTC_LAB_SHA256=<hex>            (optional, checked when set)
//	UPN_WEBRTC_LAB_ALT_PORTS=8443,2053     (optional: extra profile endpoints after the primary, the way an
//	                                         installer-written upn://v2 profile lists the alternate ports; the M7
//	                                         failover run drops the primary and expects the session to land on one)
func TestLabDaemonWebRTC(t *testing.T) {
	portStr := os.Getenv("UPN_WEBRTC_LAB_PORT")
	if portStr == "" {
		t.Skip("UPN_WEBRTC_LAB_PORT not set; skipping real-daemon lab test")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("UPN_WEBRTC_LAB_PORT: %v", err)
	}
	addr := os.Getenv("UPN_WEBRTC_LAB_ADDR")
	if addr == "" {
		addr = "127.0.0.1"
	}
	fp := os.Getenv("UPN_WEBRTC_LAB_FP")
	client := os.Getenv("UPN_WEBRTC_LAB_CLIENT")
	if client == "" {
		client = "lab-client"
	}
	token := os.Getenv("UPN_WEBRTC_LAB_TOKEN")
	httpTarget := os.Getenv("UPN_WEBRTC_LAB_HTTP")
	if fp == "" || token == "" || httpTarget == "" {
		t.Fatal("UPN_WEBRTC_LAB_FP, UPN_WEBRTC_LAB_TOKEN and UPN_WEBRTC_LAB_HTTP are required")
	}
	path := os.Getenv("UPN_WEBRTC_LAB_PATH")
	if path == "" {
		path = "/blob32m.bin"
	}
	wantSHA := strings.ToLower(strings.TrimSpace(os.Getenv("UPN_WEBRTC_LAB_SHA256")))

	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	c := NewController()
	if err := c.SetTransport(TransportWebRTC); err != nil {
		t.Fatal(err)
	}
	// The lab daemon listens on loopback, so the client must allow loopback
	// candidates; production uses the default (loopback excluded).
	// NewTransport() picks up the ClientHello profile from the environment
	// (auto by default); loopback is allowed only because the lab daemon runs here.
	tr := webrtc.NewTransport()
	tr.Dial.IncludeLoopback = true
	c.SetWebRTCTransport(tr)
	c.SetProbeTimeout(5 * time.Second)

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	endpoints := []config.WebRTCEndpoint{{Transport: config.V2TransportDirect, Address: addr, Port: port, DTLSFingerprint: fp}}
	for _, alt := range strings.Split(os.Getenv("UPN_WEBRTC_LAB_ALT_PORTS"), ",") {
		alt = strings.TrimSpace(alt)
		if alt == "" {
			continue
		}
		altPort, err := strconv.Atoi(alt)
		if err != nil {
			t.Fatalf("UPN_WEBRTC_LAB_ALT_PORTS: %v", err)
		}
		endpoints = append(endpoints, config.WebRTCEndpoint{Transport: config.V2TransportDirect, Address: addr, Port: altPort, DTLSFingerprint: fp})
	}
	payload := config.V2ProfilePayload{
		ProtocolVersion:   config.ProtocolVersionV2,
		ProfileID:         "lab-v2",
		ProfileName:       "Lab daemon",
		IssuedAt:          now.Add(-time.Hour).Unix(),
		ExpiresAt:         now.Add(24 * time.Hour).Unix(),
		ServerEndpoints:   endpoints,
		ClientCredentials: config.V2ClientCredentials{ClientID: client, AuthToken: token},
		MTU:               1280,
		RoutingPolicy:     config.RoutingPolicy{FullTunnel: true},
		DNSDefaults:       config.DNSDefaults{Mode: "auto"},
		VPNAddresses:      config.VPNAddresses{IPv4CIDR: "10.88.0.0/24"},
	}
	if err := config.SignV2Profile(&payload, priv); err != nil {
		t.Fatalf("sign: %v", err)
	}
	prof, err := config.ProfileFromV2(payload)
	if err != nil {
		t.Fatalf("ProfileFromV2: %v", err)
	}
	if _, err := c.Profiles().Import(*prof); err != nil {
		t.Fatalf("import: %v", err)
	}

	rec := recordStates(c)
	start := time.Now()
	if err := c.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	st := waitStateWithin(t, c, StateDataPlaneOperational, 25*time.Second)
	connectTime := time.Since(start)
	t.Logf("connect -> DataPlaneOperational in %s (state=%s stage=%s proxy=%s)", connectTime, st.State, st.Stage, st.LocalProxyAddr)

	stats0 := c.Stats()
	if stats0.Session == nil {
		t.Fatal("no session stats after connect")
	}
	t.Logf("session: id=%s vpn_ip=%s endpoint=%s probe_rtt=%.2fms probes_sent=%d probes_ok=%d",
		stats0.Session.SessionID, stats0.Session.VPNIP, stats0.Endpoint, derefFloat(stats0.LastProbeRTTMs),
		stats0.Session.ProbesSent, stats0.Session.ProbesOK)
	if stats0.Session.ProbesOK < 1 {
		t.Fatalf("probe not confirmed: %+v", stats0.Session)
	}

	// 32 MiB (or whatever the blob is) through SOCKS5 -> s-N stream -> HTTP.
	s5 := socks5Connect(t, st.LocalProxyAddr, httpTarget)
	_ = s5.SetDeadline(time.Now().Add(180 * time.Second))
	dlStart := time.Now()
	if _, err := fmt.Fprintf(s5, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, httpTarget); err != nil {
		t.Fatalf("GET: %v", err)
	}
	br := bufio.NewReaderSize(s5, 256*1024)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("response: %v", err)
	}
	h := sha256.New()
	n, err := io.Copy(h, resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("body read: %v (after %d bytes)", err, n)
	}
	dlTime := time.Since(dlStart)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	gotSHA := hex.EncodeToString(h.Sum(nil))
	t.Logf("SOCKS5 GET %s: %d bytes in %s (%.1f MiB/s) sha256=%s", path, n, dlTime, float64(n)/(1<<20)/dlTime.Seconds(), gotSHA)
	if wantSHA != "" && gotSHA != wantSHA {
		t.Fatalf("sha256 = %s, want %s", gotSHA, wantSHA)
	}

	// A second request through HTTP CONNECT (first MiB only).
	hc := httpConnect(t, st.LocalProxyAddr, httpTarget)
	_ = hc.SetDeadline(time.Now().Add(60 * time.Second))
	if _, err := fmt.Fprintf(hc, "GET %s HTTP/1.1\r\nHost: %s\r\nRange: bytes=0-1048575\r\nConnection: close\r\n\r\n", path, httpTarget); err != nil {
		t.Fatalf("CONNECT GET: %v", err)
	}
	resp2, err := http.ReadResponse(bufio.NewReader(hc), nil)
	if err != nil {
		t.Fatalf("CONNECT response: %v", err)
	}
	n2, err := io.Copy(io.Discard, resp2.Body)
	_ = resp2.Body.Close()
	if err != nil {
		t.Fatalf("CONNECT body: %v", err)
	}
	t.Logf("HTTP CONNECT GET %s: status=%d bytes=%d", path, resp2.StatusCode, n2)
	if n2 == 0 {
		t.Fatal("HTTP CONNECT returned no body")
	}

	stats := c.Stats()
	if stats.Session == nil {
		t.Fatal("no session stats after transfers")
	}
	s := stats.Session
	t.Logf("stats: probes sent/ok/failed=%d/%d/%d last_probe_rtt=%.2fms tun tx=%d/%d rx=%d/%d streams opened=%d failed=%d up=%d down=%d proxy rx=%d tx=%d reconnects=%d",
		s.ProbesSent, s.ProbesOK, s.ProbesFailed, s.LastProbeRTTMs,
		s.TunTxFrames, s.TunTxBytes, s.TunRxFrames, s.TunRxBytes,
		s.StreamsOpened, s.StreamsFailed, s.StreamBytesUp, s.StreamBytesDown,
		stats.ProxyRxBytes, stats.ProxyTxBytes, stats.Reconnects)
	if s.StreamsOpened < 2 || s.StreamsFailed != 0 {
		t.Fatalf("stream counters: opened=%d failed=%d", s.StreamsOpened, s.StreamsFailed)
	}
	if s.StreamBytesDown < uint64(n) {
		t.Fatalf("stream bytes down = %d, less than the %d body bytes", s.StreamBytesDown, n)
	}
	if s.StreamBytesUp == 0 || s.TunTxFrames == 0 || s.TunRxFrames == 0 {
		t.Fatalf("counters not moving: %+v", s)
	}
	states, _ := rec.snapshot()
	t.Logf("states: %v", states)

	if err := c.Disconnect(); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
}

func derefFloat(p *float64) float64 {
	if p == nil {
		return 0
	}
	return *p
}
