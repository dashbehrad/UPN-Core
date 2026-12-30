package controller

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/webrtc"
)

// TestLabDaemonTUN is the M4 end-to-end check of TUN mode against the local lab
// daemon: a real /dev/net/tun adapter on this Linux host, OS traffic routed
// through it by the WebRTC tun channel, and the adapter/routes removed again on
// disconnect. It needs root (to open /dev/net/tun and change routes) and is
// skipped unless UPN_WEBRTC_LAB_TUN=1 is set, together with the same
// UPN_WEBRTC_LAB_* variables as TestLabDaemonWebRTC. UPN_WEBRTC_LAB_HTTP must
// be an HTTP server address that is NOT the tunnel gateway and is not reached
// locally by the kernel: the test adds a route for it through the adapter
// (UPN_WEBRTC_LAB_TUN_ROUTE, default "<host>/32"), e.g. a secondary address
// on the lab host such as 192.168.77.1:18081.
//
// The test runs in host-only route mode (SetTUNDefaultRoute(false)): the lab
// daemon runs on the same host, so taking over the default route would loop
// the client's own traffic. Default-route takeover (0.0.0.0/1 + 128.0.0.0/1)
// and DNS restore stay on the Windows/real-network checklist.
//
// When the daemon runs on the same host as this test, run the test binary in
// its own network namespace (e.g. "ip netns exec upnlab-client ..." with a
// veth uplink to the lab host and UPN_WEBRTC_LAB_ADDR set to the host's veth
// address). Otherwise the client's TUN adapter would assign the lease address
// (10.88.0.x) as a local address on the host itself, and the server kernel
// would drop its own forwarded packets to that address as a martian source
// ("martian source 10.88.0.x ... on dev upn-srv0"). That is a same-host lab
// artifact; a real client's lease address is never local on the server.
func TestLabDaemonTUN(t *testing.T) {
	if os.Getenv("UPN_WEBRTC_LAB_TUN") == "" {
		t.Skip("UPN_WEBRTC_LAB_TUN not set; skipping real-TUN lab test")
	}
	portStr := os.Getenv("UPN_WEBRTC_LAB_PORT")
	if portStr == "" {
		t.Fatal("UPN_WEBRTC_LAB_PORT is required")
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
	targetHost, _, err := net.SplitHostPort(httpTarget)
	if err != nil {
		t.Fatalf("UPN_WEBRTC_LAB_HTTP: %v", err)
	}

	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	c := NewController()
	if err := c.SetTransport(TransportWebRTC); err != nil {
		t.Fatal(err)
	}
	// The lab daemon listens on loopback, so the client must allow loopback
	// candidates; production uses the default (loopback excluded).
	c.SetWebRTCTransport(&webrtc.Transport{Dial: webrtc.DialConfig{IncludeLoopback: true}})
	c.SetMode(ModeTUN)
	c.SetTUNDefaultRoute(false)
	c.SetProbeTimeout(5 * time.Second)

	prof := labV2Profile(t, "lab-v2-tun", addr, port, fp, client, token, "10.88.0.0/24")
	// Running as root uses /etc/upn/profiles.json, which survives between
	// runs; drop a previous copy so the throwaway signing key can change.
	_ = c.Profiles().Remove(prof.ProfileID)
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
	t.Logf("connect -> DataPlaneOperational in %s (state=%s stage=%s transport=%s endpoint=%s)",
		connectTime, st.State, st.Stage, st.ActiveTransport, st.Endpoint)
	if st.ActiveTransport != transportWebRCTTUN {
		t.Fatalf("active_transport = %q, want %q", st.ActiveTransport, transportWebRCTTUN)
	}
	if st.LocalProxyAddr != "" {
		t.Fatalf("TUN mode must not start the local proxy, got %q", st.LocalProxyAddr)
	}
	tunSt := c.TUN().Status()
	if !tunSt.Active || tunSt.AdapterName == "" {
		t.Fatalf("tun status not active: %+v", tunSt)
	}
	adapter := tunSt.AdapterName
	t.Logf("tun adapter %s: %+v", adapter, tunSt)
	// The profile carries the default tunnel MTU 1280; the adapter must use it.
	if tunSt.MTU != 1280 {
		t.Fatalf("adapter mtu = %d, want 1280", tunSt.MTU)
	}
	if tunSt.KillSwitch || tunSt.DefaultRoute {
		t.Fatalf("unexpected kill switch / default route in host-only lab mode: %+v", tunSt)
	}

	// OS view: the adapter exists with the lease address and the gateway route.
	link := ipCmd(t, "link", "show", "dev", adapter)
	if !strings.Contains(link, "mtu 1280") || !strings.Contains(link, "UP") {
		t.Fatalf("ip link show %s: %s", adapter, link)
	}
	addrOut := ipCmd(t, "-4", "addr", "show", "dev", adapter)
	stats0 := c.Stats()
	vpnIP := ""
	if stats0.Session != nil {
		vpnIP = stats0.Session.VPNIP
	}
	if vpnIP == "" || !strings.Contains(addrOut, vpnIP+"/") {
		t.Fatalf("adapter address %q does not carry the lease %q", addrOut, vpnIP)
	}
	routes := ipCmd(t, "route", "show")
	// In host-only mode the gateway is routed via the adapter; the tunnel
	// target must not have a route through the physical interface.
	gwLine := ""
	for _, line := range strings.Split(routes, "\n") {
		if strings.HasPrefix(line, "10.88.0.1 ") && strings.Contains(line, "dev "+adapter) {
			gwLine = line
		}
	}
	if gwLine == "" {
		t.Fatalf("no gateway route via %s in:\n%s", adapter, routes)
	}
	t.Logf("route: %s", strings.TrimSpace(gwLine))

	// Host-only lab mode only routes the gateway through the adapter, and the
	// gateway address is local to this host, so kernel traffic to it never
	// leaves the loopback path. Route the HTTP target (a secondary address on
	// the host that is not the gateway) through the adapter instead: that is
	// the same thing default-route mode does for internet destinations, and
	// it exercises kernel -> upn0 -> tun channel -> server TUN -> kernel ->
	// back with real sockets.
	targetRoute := strings.TrimSpace(os.Getenv("UPN_WEBRTC_LAB_TUN_ROUTE"))
	if targetRoute == "" {
		targetRoute = targetHost + "/32"
	}
	ipCmd(t, "route", "replace", targetRoute, "dev", adapter)
	t.Logf("route added for the test target: %s dev %s", targetRoute, adapter)
	if got := ipCmd(t, "route", "get", targetHost); !strings.Contains(got, "dev "+adapter) {
		t.Fatalf("target %s is not routed via %s: %s", targetHost, adapter, got)
	}

	// OS ICMP echo to the target through the TUN adapter. The second run uses
	// a 1252-byte payload: 20 (IPv4) + 8 (ICMP) + 1252 = 1280 bytes, exactly
	// the tunnel MTU, so a full-size packet crosses the tun channel in both
	// directions (client TUN -> server TUN and the echo reply back). The
	// server drops packets larger than its MTU, so this only succeeds if it
	// accepts a 1280-byte client packet.
	rtt, err := pingViaOS(t, targetHost, 4, 16)
	if err != nil {
		if dbg := c.Stats(); dbg.Session != nil {
			t.Logf("stats at failure: state=%s stage=%s session=%+v", dbg.State, dbg.Stage, *dbg.Session)
		}
		t.Fatalf("ICMP via TUN: %v", err)
	}
	t.Logf("ICMP echo to %s through TUN (28-byte packets): rtt=%s", targetHost, rtt)
	bigRTT, err := pingViaOS(t, targetHost, 4, 1252)
	if err != nil {
		if dbg := c.Stats(); dbg.Session != nil {
			t.Logf("stats at failure: state=%s stage=%s session=%+v", dbg.State, dbg.Stage, *dbg.Session)
		}
		t.Fatalf("full-size (1280-byte) ICMP via TUN: %v", err)
	}
	t.Logf("ICMP echo to %s through TUN (1280-byte packets): rtt=%s", targetHost, bigRTT)

	// 32 MiB HTTP GET over the TUN adapter (TCP through s-N streams on the
	// server side, packets carried by the tun channel).
	hc := &http.Client{Timeout: 180 * time.Second}
	dlStart := time.Now()
	resp, err := hc.Get("http://" + httpTarget + path)
	if err != nil {
		t.Fatalf("HTTP GET through TUN: %v", err)
	}
	h := sha256.New()
	n, err := io.Copy(h, resp.Body)
	_ = resp.Body.Close()
	dlTime := time.Since(dlStart)
	if err != nil {
		t.Fatalf("body read: %v (after %d bytes)", err, n)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	gotSHA := hex.EncodeToString(h.Sum(nil))
	t.Logf("TUN HTTP GET %s: %d bytes in %s (%.1f MiB/s) sha256=%s", path, n, dlTime, float64(n)/(1<<20)/dlTime.Seconds(), gotSHA)
	if wantSHA != "" && gotSHA != wantSHA {
		t.Fatalf("sha256 = %s, want %s", gotSHA, wantSHA)
	}

	stats := c.Stats()
	if stats.Session == nil {
		t.Fatal("no session stats after transfers")
	}
	s := stats.Session
	t.Logf("stats: vpn_ip=%s probes sent/ok/failed=%d/%d/%d tun tx=%d frames/%d bytes (dropped %d) rx=%d frames/%d bytes streams opened=%d failed=%d down=%d reconnects=%d",
		s.VPNIP, s.ProbesSent, s.ProbesOK, s.ProbesFailed,
		s.TunTxFrames, s.TunTxBytes, s.TunTxDropped, s.TunRxFrames, s.TunRxBytes,
		s.StreamsOpened, s.StreamsFailed, s.StreamBytesDown, s.Reconnects)
	if s.TunTxFrames < 4 || s.TunRxFrames < 4 {
		t.Fatalf("tun counters not moving: tx=%d rx=%d", s.TunTxFrames, s.TunRxFrames)
	}
	if s.TunTxDropped != 0 {
		t.Fatalf("tun tx dropped %d frames", s.TunTxDropped)
	}
	// TUN mode carries whole IP packets over the tun channel and the server
	// forwards them with the kernel stack, so s-N streams are not involved
	// (they carry System Proxy mode traffic). The 32 MiB body above shows up
	// as tun frames instead: every byte of it arrived as rx frames.
	if s.TunRxBytes < uint64(n) {
		t.Fatalf("tun rx bytes = %d, less than the %d body bytes", s.TunRxBytes, n)
	}
	if s.StreamsFailed != 0 {
		t.Fatalf("stream failures in TUN mode: %d", s.StreamsFailed)
	}
	if s.ProbesOK < 1 {
		t.Fatalf("probe not confirmed: %+v", s)
	}
	states, _ := rec.snapshot()
	t.Logf("states: %v", states)

	// Disconnect must remove the adapter and its routes.
	if err := c.Disconnect(); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	if out, err := exec.Command("ip", "link", "show", "dev", adapter).CombinedOutput(); err == nil {
		t.Fatalf("adapter %s still present after disconnect: %s", adapter, out)
	}
	after := ipCmd(t, "route", "show")
	if strings.Contains(after, "dev "+adapter) {
		t.Fatalf("routes via %s remain after disconnect:\n%s", adapter, after)
	}
	if c.TUN().Status().Active {
		t.Fatalf("tun status still active after disconnect")
	}
	if c.Stats().Session != nil {
		t.Fatalf("session stats still present after disconnect")
	}
	t.Logf("disconnect: adapter %s and its routes removed", adapter)
}

func ipCmd(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("ip %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// labV2Profile builds a signed upn://v2 profile payload for the lab daemon
// with a throwaway Ed25519 key (the lab daemon does not pin the profile
// signing key; production clients pin it from the imported profile).
func labV2Profile(t *testing.T, id, addr string, port int, fp, client, token, subnet string) *config.CanonicalProfile {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	payload := config.V2ProfilePayload{
		ProtocolVersion:   config.ProtocolVersionV2,
		ProfileID:         id,
		ProfileName:       "Lab TUN",
		IssuedAt:          now.Add(-time.Hour).Unix(),
		ExpiresAt:         now.Add(24 * time.Hour).Unix(),
		ServerEndpoints:   []config.WebRTCEndpoint{{Transport: config.V2TransportDirect, Address: addr, Port: port, DTLSFingerprint: fp}},
		ClientCredentials: config.V2ClientCredentials{ClientID: client, AuthToken: token},
		MTU:               1280,
		RoutingPolicy:     config.RoutingPolicy{FullTunnel: true},
		DNSDefaults:       config.DNSDefaults{Mode: "auto"},
		VPNAddresses:      config.VPNAddresses{IPv4CIDR: subnet},
	}
	if err := config.SignV2Profile(&payload, priv); err != nil {
		t.Fatalf("sign: %v", err)
	}
	prof, err := config.ProfileFromV2(payload)
	if err != nil {
		t.Fatalf("ProfileFromV2: %v", err)
	}
	return prof
}

// pingViaOS sends ICMP echo requests through a raw IPv4 socket, so the kernel
// routes them through the TUN adapter. Requires CAP_NET_RAW (root).
func pingViaOS(t *testing.T, dst string, count, payload int) (time.Duration, error) {
	t.Helper()
	conn, err := net.DialTimeout("ip4:icmp", dst, 5*time.Second)
	if err != nil {
		return 0, fmt.Errorf("dial ip4:icmp: %w", err)
	}
	defer conn.Close()
	var best time.Duration
	for seq := 1; seq <= count; seq++ {
		msg := make([]byte, 8+payload)
		msg[0] = 8 // echo request
		msg[4] = 0x55
		msg[5] = 0x4e
		msg[6] = 0
		msg[7] = byte(seq)
		for i := 8; i < len(msg); i++ {
			msg[i] = byte(i)
		}
		copy(msg[8:], "upn-tun-lab-ping")
		cs := icmpChecksumLocal(msg)
		msg[2] = byte(cs >> 8)
		msg[3] = byte(cs)
		start := time.Now()
		if _, err := conn.Write(msg); err != nil {
			return 0, fmt.Errorf("write echo: %w", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 1500)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return 0, fmt.Errorf("read echo reply: %w", err)
			}
			icmp := buf[:n]
			// Raw IPv4 sockets on Linux deliver the IP header with the reply.
			if n >= 20 && buf[0]>>4 == 4 {
				hlen := int(buf[0]&0x0f) * 4
				if hlen >= 20 && n > hlen {
					icmp = buf[hlen:n]
				}
			}
			if len(icmp) >= 8 && icmp[0] == 0 && icmp[7] == byte(seq) {
				rtt := time.Since(start)
				if best == 0 || rtt < best {
					best = rtt
				}
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return best, nil
}

func icmpChecksumLocal(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
