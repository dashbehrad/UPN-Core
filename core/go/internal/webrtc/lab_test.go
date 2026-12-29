package webrtc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestLabDaemon exercises a real upnd over UDP. It is skipped unless
// UPN_WEBRTC_LAB_PORT is set:
//
//	UPN_WEBRTC_LAB_PORT=3478            UDP port of the daemon's WebRTC listener
//	UPN_WEBRTC_LAB_ADDR=127.0.0.1       daemon address (default 127.0.0.1)
//	UPN_WEBRTC_LAB_FP="sha-256 AB:.."   DTLS fingerprint (webrtc.pin)
//	UPN_WEBRTC_LAB_CLIENT=lab-client    client id
//	UPN_WEBRTC_LAB_TOKEN=<hex token>    client auth token
//	UPN_WEBRTC_LAB_DNS=example.com      name to resolve over the dns channel (optional)
//	UPN_WEBRTC_LAB_HTTP=127.0.0.1:18080 local HTTP target for the s-1 stream (optional)
//	UPN_WEBRTC_LAB_GATEWAY=10.88.0.1    tunnel gateway to ICMP-echo (default 10.88.0.1)
func TestLabDaemon(t *testing.T) {
	portStr := os.Getenv("UPN_WEBRTC_LAB_PORT")
	if portStr == "" {
		t.Skip("UPN_WEBRTC_LAB_PORT not set")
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
	clientID := os.Getenv("UPN_WEBRTC_LAB_CLIENT")
	if clientID == "" {
		clientID = "lab-client"
	}
	token := os.Getenv("UPN_WEBRTC_LAB_TOKEN")
	if token == "" {
		t.Fatal("UPN_WEBRTC_LAB_TOKEN is required")
	}
	cfg := DialConfig{
		Endpoint:    Endpoint{Addr: addr, Port: port, Fingerprint: fp},
		ClientID:    clientID,
		Key:         CredentialKey(token),
		MTU:         1100,
		AuthTimeout: 15 * time.Second,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	start := time.Now()
	sess, err := Dial(ctx, cfg)
	if err != nil {
		t.Fatalf("Dial lab daemon: %v", err)
	}
	defer sess.Close()
	t.Logf("lab session up in %s: vpn_ip=%s mtu=%d dns=%s token=%s", time.Since(start), sess.Auth.VPNIP, sess.Auth.MTU, sess.Auth.DNS, sess.Auth.SessionToken)
	if sess.Auth.VPNIP == "" || sess.Auth.SessionToken == "" {
		t.Fatalf("auth_ok incomplete: %+v", sess.Auth)
	}
	lease := mustIPv4(t, sess.Auth.VPNIP)

	// tun: ICMP echo to the tunnel gateway and back through the TUN.
	gateway := os.Getenv("UPN_WEBRTC_LAB_GATEWAY")
	if gateway == "" {
		gateway = "10.88.0.1"
	}
	gw := mustIPv4(t, gateway)
	tunCh := make(chan []byte, 64)
	sess.OnTun(func(p []byte) {
		select {
		case tunCh <- append([]byte(nil), p...):
		default:
		}
	})
	const icmpID = 0x5150
	req := ipv4Packet(lease, gw, 1, icmpEcho(icmpID, 1, []byte("upn-webrtc-lab")))
	t0 := time.Now()
	if err := sess.SendTun(req); err != nil {
		t.Fatalf("SendTun: %v", err)
	}
	deadline := time.After(10 * time.Second)
	gotReply := false
	for !gotReply {
		select {
		case p := <-tunCh:
			if len(p) >= 28 && p[9] == 1 && p[20] == 0 && binary.BigEndian.Uint16(p[24:26]) == icmpID {
				gotReply = true
				t.Logf("tun ICMP echo to gateway %s round trip in %s (%d bytes)", gateway, time.Since(t0), len(p))
			}
		case <-deadline:
			t.Fatal("no ICMP echo reply from the tunnel gateway within 10s")
		}
	}

	// dns channel.
	if name := os.Getenv("UPN_WEBRTC_LAB_DNS"); name != "" {
		dctx, dcancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer dcancel()
		t1 := time.Now()
		reply, err := sess.Resolve(dctx, name, 1)
		if err != nil {
			t.Fatalf("Resolve %s: %v", name, err)
		}
		if reply.RCode != 0 || len(reply.Answers) == 0 {
			t.Fatalf("Resolve %s: rcode=%d answers=%v", name, reply.RCode, reply.Answers)
		}
		t.Logf("dns %s -> %s (ttl %d) in %s", name, reply.Answers[0].Data, reply.Answers[0].TTL, time.Since(t1))
	}

	// s-1 stream to a local HTTP target.
	if target := os.Getenv("UPN_WEBRTC_LAB_HTTP"); target != "" {
		sctx, scancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer scancel()
		t2 := time.Now()
		st, err := sess.OpenStream(sctx, target)
		if err != nil {
			t.Fatalf("OpenStream %s: %v", target, err)
		}
		path := os.Getenv("UPN_WEBRTC_LAB_HTTP_PATH")
		if path == "" {
			path = "/"
		}
		if _, err := st.Write([]byte(fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, target))); err != nil {
			t.Fatalf("stream write: %v", err)
		}
		if err := st.CloseWrite(); err != nil {
			t.Fatalf("CloseWrite: %v", err)
		}
		body, err := io.ReadAll(st)
		if err != nil {
			t.Fatalf("stream read: %v", err)
		}
		_ = st.Close()
		sep := bytes.Index(body, []byte("\r\n\r\n"))
		statusLine := ""
		if sep >= 0 {
			statusLine = strings.SplitN(string(body[:sep]), "\r\n", 2)[0]
		}
		if sep < 0 || !strings.HasPrefix(statusLine, "HTTP/1.") || !strings.HasSuffix(statusLine, " 200 OK") {
			t.Fatalf("unexpected HTTP response (%d bytes): %q", len(body), string(body[:min(len(body), 80)]))
		}
		payload := body[sep+4:]
		sum := sha256.Sum256(payload)
		got := hex.EncodeToString(sum[:])
		rate := float64(len(payload)) / time.Since(t2).Seconds() / (1 << 20)
		t.Logf("s-1 HTTP GET http://%s%s -> %d body bytes in %s (%.1f MiB/s), sha256 %s", target, path, len(payload), time.Since(t2), rate, got)
		if want := strings.ToLower(os.Getenv("UPN_WEBRTC_LAB_HTTP_SHA256")); want != "" && got != want {
			t.Fatalf("payload sha256 = %s, want %s", got, want)
		}
	}

	// Unknown-ufrag and bad-MAC behaviour against the real daemon: a wrong
	// token derives a ufrag the server does not know, so ICE never comes up.
	// Resume: a second session on another credential slot, presenting the
	// session token, takes over the same lease (live handover).
	rcfg := cfg
	rcfg.Slot = 1
	rcfg.ResumeToken = sess.Auth.SessionToken
	rctx, rcancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer rcancel()
	s2, err := Dial(rctx, rcfg)
	if err != nil {
		t.Fatalf("resume Dial: %v", err)
	}
	defer s2.Close()
	if s2.Auth.VPNIP != sess.Auth.VPNIP {
		t.Fatalf("resume got lease %s, want %s", s2.Auth.VPNIP, sess.Auth.VPNIP)
	}
	if s2.Auth.SessionToken == "" || s2.Auth.SessionToken == sess.Auth.SessionToken {
		t.Fatalf("resume token not rotated: %q -> %q", sess.Auth.SessionToken, s2.Auth.SessionToken)
	}
	t.Logf("resume on slot 1 kept lease %s with a new session token", s2.Auth.VPNIP)

	badCfg := cfg
	badCfg.Key = CredentialKey("ffffffffffffffffffffffffffffffffffffffffffffffff")
	bctx, bcancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer bcancel()
	if s, err := Dial(bctx, badCfg); err == nil {
		_ = s.Close()
		t.Fatal("Dial with a wrong token succeeded")
	} else {
		t.Logf("wrong token rejected as expected: %v", err)
	}
}
