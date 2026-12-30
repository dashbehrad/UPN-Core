//go:build linux

package servervpn

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// --- helpers -------------------------------------------------------------

func buildTestDNSQuery(id uint16, name string, qtype uint16) []byte {
	b := make([]byte, 0, 64)
	b = append(b, byte(id>>8), byte(id))
	b = append(b, 0x01, 0x00) // RD
	b = append(b, 0, 1, 0, 0, 0, 0, 0, 0)
	for _, label := range strings.Split(name, ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0)
	b = append(b, byte(qtype>>8), byte(qtype))
	b = append(b, 0, 1) // IN
	return b
}

func buildTestDNSReply(query []byte, ips ...net.IP) []byte {
	reply := make([]byte, len(query))
	copy(reply, query)
	reply[2] = 0x81 // QR, RD
	reply[3] = 0x80 // RA, NOERROR
	binary.BigEndian.PutUint16(reply[6:8], uint16(len(ips)))
	for _, ip := range ips {
		v4 := ip.To4()
		reply = append(reply, 0xc0, 0x0c) // pointer to question name
		reply = append(reply, 0, 1)       // TYPE A
		reply = append(reply, 0, 1)       // CLASS IN
		reply = append(reply, 0, 0, 0, 60)
		reply = append(reply, 0, 4)
		reply = append(reply, v4...)
	}
	return reply
}

func buildTestTruncatedReply(query []byte) []byte {
	reply := make([]byte, len(query))
	copy(reply, query)
	reply[2] = 0x83 // QR, TC, RD
	reply[3] = 0x80 // RA
	return reply
}

// verifyIPv4UDP checks the IPv4 header and UDP checksums of pkt.
func verifyIPv4UDP(t *testing.T, pkt []byte) {
	t.Helper()
	if len(pkt) < 28 {
		t.Fatalf("packet too short: %d", len(pkt))
	}
	if pkt[0]>>4 != 4 {
		t.Fatalf("not IPv4: version %d", pkt[0]>>4)
	}
	if pkt[9] != 17 {
		t.Fatalf("not UDP: protocol %d", pkt[9])
	}
	if got := ipv4HeaderChecksum(pkt[:20]); got != 0 {
		t.Fatalf("IPv4 header checksum invalid: %#x", got)
	}
	udp := pkt[20:]
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(pkt[12:14])) + uint32(binary.BigEndian.Uint16(pkt[14:16]))
	sum += uint32(binary.BigEndian.Uint16(pkt[16:18])) + uint32(binary.BigEndian.Uint16(pkt[18:20]))
	sum += uint32(17) + uint32(len(udp))
	for i := 0; i+1 < len(udp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(udp[i : i+2]))
	}
	if len(udp)%2 == 1 {
		sum += uint32(udp[len(udp)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	if ^uint16(sum) != 0 {
		t.Fatalf("UDP checksum invalid: %#x", ^uint16(sum))
	}
}

func startFakeUDPUpstream(t *testing.T, handler func(query []byte) []byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if reply := handler(append([]byte(nil), buf[:n]...)); reply != nil {
				_, _ = pc.WriteTo(reply, addr)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func startFakeTCPUpstream(t *testing.T, handler func(query []byte) []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(hdr[:]))
				query := make([]byte, n)
				if _, err := io.ReadFull(c, query); err != nil {
					return
				}
				reply := handler(query)
				if reply == nil {
					return
				}
				frame := make([]byte, 2+len(reply))
				binary.BigEndian.PutUint16(frame[:2], uint16(len(reply)))
				copy(frame[2:], reply)
				_, _ = c.Write(frame)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func newDNSTestServer(t *testing.T, upstreams []string) (*RawServer, *fakeTun, *rawClient, [4]byte) {
	t.Helper()
	ft := newFakeTun()
	srv := &RawServer{
		cfg:          Config{MTU: 1380, DNS: "1.1.1.1", DNSUpstreams: upstreams},
		tun:          ft,
		gateway:      [4]byte{10, 88, 0, 1},
		gatewayDNS:   "10.88.0.1",
		dnsUpstreams: upstreams,
		dnsSem:       make(chan struct{}, dnsMaxInflight),
		dnsTimeout:   150 * time.Millisecond,
		dohTimeout:   2 * time.Second,
		dohClient:    &http.Client{Timeout: 2 * time.Second},
		clients:      make(map[[4]byte]*rawClient),
		reserved:     make(map[[4]byte]bool),
	}
	clientIP := [4]byte{10, 88, 0, 2}
	c := &rawClient{send: make(chan []byte, 8), done: make(chan struct{})}
	srv.clients[clientIP] = c
	return srv, ft, c, clientIP
}

// --- tests ---------------------------------------------------------------

func TestBuildUDPIPv4PacketChecksums(t *testing.T) {
	src := [4]byte{10, 88, 0, 1}
	dst := [4]byte{10, 88, 0, 2}
	payload := []byte("hello-dns")
	pkt := buildUDPIPv4Packet(src, dst, 53, 40000, payload)
	verifyIPv4UDP(t, pkt)
	if pkt[12] != src[0] || pkt[15] != src[3] || pkt[16] != dst[0] || pkt[19] != dst[3] {
		t.Fatalf("unexpected addresses in packet")
	}
	if got := binary.BigEndian.Uint16(pkt[20:22]); got != 53 {
		t.Fatalf("src port = %d, want 53", got)
	}
	if got := binary.BigEndian.Uint16(pkt[22:24]); got != 40000 {
		t.Fatalf("dst port = %d, want 40000", got)
	}
	if got := binary.BigEndian.Uint16(pkt[24:26]); got != uint16(8+len(payload)) {
		t.Fatalf("udp length = %d, want %d", got, 8+len(payload))
	}
	if string(pkt[28:]) != string(payload) {
		t.Fatalf("payload mismatch")
	}
	// Odd-length payload must still checksum correctly.
	odd := buildUDPIPv4Packet(src, dst, 53, 40000, []byte("abc"))
	verifyIPv4UDP(t, odd)
}

func TestNormalizeDNSUpstreams(t *testing.T) {
	got := normalizeDNSUpstreams([]string{"9.9.9.9", "127.0.0.1", "10.0.0.1", "9.9.9.9"}, "8.8.8.8")
	if len(got) != 2 || got[0] != "9.9.9.9" || got[1] != "8.8.8.8" {
		t.Fatalf("normalizeDNSUpstreams = %v, want [9.9.9.9 8.8.8.8]", got)
	}
	// Empty list and unusable legacy value fall back to public resolvers.
	got = normalizeDNSUpstreams(nil, "127.0.0.1")
	if len(got) != 2 || got[0] != "9.9.9.9" || got[1] != "1.1.1.1" {
		t.Fatalf("normalizeDNSUpstreams fallback = %v, want [9.9.9.9 1.1.1.1]", got)
	}
	// host:port entries are preserved (local resolvers, tests).
	got = normalizeDNSUpstreams([]string{"127.0.0.1:5353"}, "")
	if len(got) != 1 || got[0] != "127.0.0.1:5353" {
		t.Fatalf("normalizeDNSUpstreams host:port = %v", got)
	}
}

func TestRawServerInfoAdvertisesGatewayDNS(t *testing.T) {
	srv := &RawServer{cfg: Config{MTU: 1380, DNS: "9.9.9.9"}, gatewayDNS: "10.88.0.1"}
	if mtu, dns := srv.Info(); mtu != 1380 || dns != "10.88.0.1" {
		t.Fatalf("Info() = (%d, %q), want (1380, 10.88.0.1)", mtu, dns)
	}
	// With the proxy disabled the configured resolver is advertised instead.
	srv = &RawServer{cfg: Config{MTU: 1380, DNS: "9.9.9.9"}}
	if _, dns := srv.Info(); dns != "9.9.9.9" {
		t.Fatalf("Info() dns = %q, want 9.9.9.9", dns)
	}
}

func TestDNSProxyAnswersGatewayQuery(t *testing.T) {
	query := buildTestDNSQuery(0x1234, "api.ipwho.is", 1)
	upstreamQuery := make(chan []byte, 1)
	upstream := startFakeUDPUpstream(t, func(q []byte) []byte {
		upstreamQuery <- q
		return buildTestDNSReply(q, net.IPv4(64, 233, 160, 6))
	})
	srv, ft, c, clientIP := newDNSTestServer(t, []string{upstream})

	clientPkt := buildUDPIPv4Packet(clientIP, srv.gateway, 40000, 53, query)
	if err := srv.handleClientPacket(c, clientIP, clientPkt); err != nil {
		t.Fatalf("handleClientPacket: %v", err)
	}
	select {
	case got := <-c.send:
		verifyIPv4UDP(t, got)
		if binary.BigEndian.Uint16(got[20:22]) != 53 || binary.BigEndian.Uint16(got[22:24]) != 40000 {
			t.Fatalf("reply ports wrong: %d -> %d", binary.BigEndian.Uint16(got[20:22]), binary.BigEndian.Uint16(got[22:24]))
		}
		if got[12] != 10 || got[13] != 88 || got[14] != 0 || got[15] != 1 {
			t.Fatalf("reply source = %v, want gateway 10.88.0.1", got[12:16])
		}
		if got[16] != clientIP[0] || got[19] != clientIP[3] {
			t.Fatalf("reply destination = %v, want client", got[16:20])
		}
		payload := got[28:]
		if len(payload) < 12 || binary.BigEndian.Uint16(payload[0:2]) != 0x1234 {
			t.Fatalf("DNS reply id mismatch")
		}
		if binary.BigEndian.Uint16(payload[6:8]) != 1 {
			t.Fatalf("expected one answer, got %d", binary.BigEndian.Uint16(payload[6:8]))
		}
		if payload[len(payload)-4] != 64 || payload[len(payload)-1] != 6 {
			t.Fatalf("unexpected answer address: %v", payload[len(payload)-4:])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for DNS reply")
	}
	select {
	case got := <-upstreamQuery:
		if string(got) != string(query) {
			t.Fatalf("upstream received altered query")
		}
	default:
		t.Fatal("query was not forwarded to upstream")
	}
	// The DNS packet must never reach the TUN device (egress policy blocks
	// private destinations, and the gateway is answered locally).
	select {
	case pkt := <-ft.written:
		t.Fatalf("DNS packet leaked to TUN: %v", pkt)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestDNSProxyDropsSpoofedSourceAndNonDNS(t *testing.T) {
	upstream := startFakeUDPUpstream(t, func(q []byte) []byte { return buildTestDNSReply(q, net.IPv4(1, 2, 3, 4)) })
	srv, ft, c, clientIP := newDNSTestServer(t, []string{upstream})
	query := buildTestDNSQuery(0x4321, "example.com", 1)

	// Spoofed source address: dropped, no reply, nothing on TUN.
	spoofed := buildUDPIPv4Packet([4]byte{10, 88, 0, 99}, srv.gateway, 40000, 53, query)
	_ = srv.handleClientPacket(c, clientIP, spoofed)

	// UDP to the gateway but not port 53: dropped by policy, not answered.
	nonDNS := buildUDPIPv4Packet(clientIP, srv.gateway, 40000, 4444, query)
	_ = srv.handleClientPacket(c, clientIP, nonDNS)

	select {
	case pkt := <-c.send:
		t.Fatalf("unexpected reply for spoofed/non-DNS packet: %v", pkt)
	case <-time.After(150 * time.Millisecond):
	}
	select {
	case pkt := <-ft.written:
		t.Fatalf("spoofed/non-DNS packet reached TUN: %v", pkt)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestDNSProxyAAAAAnsweredWithNoData(t *testing.T) {
	upstreamHits := make(chan []byte, 1)
	upstream := startFakeUDPUpstream(t, func(q []byte) []byte {
		upstreamHits <- q
		return buildTestDNSReply(q, net.ParseIP("2606:4700:4700::1111"))
	})
	srv, _, c, clientIP := newDNSTestServer(t, []string{upstream})
	query := buildTestDNSQuery(0x5555, "api.ipwho.is", 28) // AAAA
	pkt := buildUDPIPv4Packet(clientIP, srv.gateway, 40000, 53, query)
	if err := srv.handleClientPacket(c, clientIP, pkt); err != nil {
		t.Fatalf("handleClientPacket: %v", err)
	}
	select {
	case got := <-c.send:
		verifyIPv4UDP(t, got)
		payload := got[28:]
		if binary.BigEndian.Uint16(payload[0:2]) != 0x5555 {
			t.Fatalf("DNS id mismatch")
		}
		if payload[3]&0x0f != 0 { // RCODE NOERROR
			t.Fatalf("RCODE = %d, want NOERROR", payload[3]&0x0f)
		}
		if payload[2]&0x80 == 0 {
			t.Fatalf("QR bit not set")
		}
		if binary.BigEndian.Uint16(payload[6:8]) != 0 {
			t.Fatalf("AAAA query should return no answers, got %d", binary.BigEndian.Uint16(payload[6:8]))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for AAAA reply")
	}
	select {
	case q := <-upstreamHits:
		t.Fatalf("AAAA query should not be forwarded upstream: %v", q)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestDNSProxyTruncatedUDPFallsBackToTCP(t *testing.T) {
	query := buildTestDNSQuery(0x7777, "big.example.com", 16) // TXT
	tcpAddr := startFakeTCPUpstream(t, func(q []byte) []byte {
		reply := buildTestDNSReply(q, net.IPv4(1, 2, 3, 4))
		// Add a large TXT answer so the reply is clearly not truncated.
		binary.BigEndian.PutUint16(reply[6:8], 2)
		reply = append(reply, 0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60, 0, 200)
		reply = append(reply, bytes200()...)
		return reply
	})
	// Use the TCP listener's port for both: startFakeUDPUpstream is on a
	// different port, so build a UDP responder on the same port as TCP.
	pc, err := net.ListenPacket("udp", tcpAddr)
	if err != nil {
		t.Fatalf("listen udp on tcp port: %v", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buildTestTruncatedReply(buf[:n]), addr)
		}
	}()
	srv, _, c, clientIP := newDNSTestServer(t, []string{tcpAddr})
	pkt := buildUDPIPv4Packet(clientIP, srv.gateway, 40000, 53, query)
	if err := srv.handleClientPacket(c, clientIP, pkt); err != nil {
		t.Fatalf("handleClientPacket: %v", err)
	}
	select {
	case got := <-c.send:
		verifyIPv4UDP(t, got)
		payload := got[28:]
		if payload[2]&0x02 != 0 {
			t.Fatalf("reply should not be truncated after TCP fallback")
		}
		if binary.BigEndian.Uint16(payload[6:8]) != 2 {
			t.Fatalf("expected the full TCP answer, got %d answers", binary.BigEndian.Uint16(payload[6:8]))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for TCP-fallback DNS reply")
	}
}

func bytes200() []byte {
	b := make([]byte, 200)
	for i := range b {
		b[i] = 'a'
	}
	return b
}

func TestDNSProxyFallsBackToDoH(t *testing.T) {

	query := buildTestDNSQuery(0x8888, "ipv4.api.ipv8.net", 1)
	var dohGot []byte
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ct := r.Header.Get("Content-Type"); ct != "application/dns-message" {
			t.Errorf("DoH content type = %q", ct)
		}
		body, _ := io.ReadAll(r.Body)
		dohGot = body
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildTestDNSReply(body, net.IPv4(88, 175, 204, 78)))
	}))
	defer ts.Close()

	// Nothing listens on this port: UDP gets refused/times out, TCP dial is
	// refused, so the proxy must fall back to DoH.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	deadAddr := pc.LocalAddr().String()
	_ = pc.Close()

	srv, _, c, clientIP := newDNSTestServer(t, []string{deadAddr})
	srv.dohEndpoints = []string{ts.URL}
	pkt := buildUDPIPv4Packet(clientIP, srv.gateway, 40000, 53, query)
	if err := srv.handleClientPacket(c, clientIP, pkt); err != nil {
		t.Fatalf("handleClientPacket: %v", err)
	}
	select {
	case got := <-c.send:
		verifyIPv4UDP(t, got)
		payload := got[28:]
		if binary.BigEndian.Uint16(payload[0:2]) != 0x8888 {
			t.Fatalf("DNS id mismatch")
		}
		if payload[len(payload)-1] != 78 {
			t.Fatalf("unexpected answer address: %v", payload[len(payload)-4:])
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for DoH-fallback DNS reply")
	}
	if string(dohGot) != string(query) {
		t.Fatalf("DoH received altered query")
	}
}

func TestDNSProxyDoesNotForwardWhenAllUpstreamsFail(t *testing.T) {

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	deadAddr := pc.LocalAddr().String()
	_ = pc.Close()

	srv, ft, c, clientIP := newDNSTestServer(t, []string{deadAddr})
	// Nothing listens on the DoH endpoint either, so every path fails.
	srv.dohEndpoints = []string{"http://127.0.0.1:1/dns-query"}
	query := buildTestDNSQuery(0x9999, "example.com", 1)
	pkt := buildUDPIPv4Packet(clientIP, srv.gateway, 40000, 53, query)
	if err := srv.handleClientPacket(c, clientIP, pkt); err != nil {
		t.Fatalf("handleClientPacket: %v", err)
	}
	select {
	case got := <-c.send:
		t.Fatalf("unexpected reply when all upstreams fail: %v", got)
	case <-time.After(1 * time.Second):
	}
	select {
	case pkt := <-ft.written:
		t.Fatalf("failed DNS query leaked to TUN: %v", pkt)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestLimitDNSReplyTruncatesOversizedAnswer(t *testing.T) {
	query := buildTestDNSQuery(0x1111, "big.example.com", 1)
	small := buildTestDNSReply(query, net.IPv4(1, 2, 3, 4))
	if got := limitDNSReply(query, small); len(got) != len(small) || string(got) != string(small) {
		t.Fatalf("small-enough reply should be untouched")
	}
	big := make([]byte, 4000)
	copy(big, query)
	big[2] = 0x81
	big[3] = 0x80
	got := limitDNSReply(query, big)
	if len(got) > 512 {
		t.Fatalf("oversized reply not truncated: %d bytes", len(got))
	}
	if got[2]&0x02 == 0 {
		t.Fatalf("truncated reply must set TC bit")
	}
	if binary.BigEndian.Uint16(got[6:8]) != 0 {
		t.Fatalf("truncated reply must have no answers")
	}
}

func TestClientEDNSUDPSize(t *testing.T) {
	query := buildTestDNSQuery(0x2222, "example.com", 1)
	if got := clientEDNSUDPSize(query); got != 0 {
		t.Fatalf("query without EDNS: size = %d, want 0", got)
	}
	// Append an OPT record with UDP payload size 1232.
	opt := []byte{0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0}
	query[11] = 1 // ARCOUNT = 1
	withOpt := append(append([]byte(nil), query...), opt...)
	if got := clientEDNSUDPSize(withOpt); got != 1232 {
		t.Fatalf("EDNS UDP size = %d, want 1232", got)
	}
}

// TestDNSProxyTruncatedUDPWithPoisonedTCPFallsBackToNextUpstream: the first
// upstream truncates over UDP and its TCP answer is a block page; the proxy
// must not hand the truncated reply back while the next upstream can answer.
func TestDNSProxyTruncatedUDPWithPoisonedTCPFallsBackToNextUpstream(t *testing.T) {
	query := buildTestDNSQuery(0x8888, "big.example.com", 16)
	first := startUDPAndTCPUpstream(t,
		func(q []byte) []byte { return buildTestTruncatedReply(q) },
		func(q []byte) []byte { return buildTestDNSReply(q, net.IPv4(10, 10, 34, 36)) })
	clean := startFakeUDPUpstream(t, func(q []byte) []byte {
		return buildTestDNSReply(q, net.IPv4(1, 1, 1, 1))
	})
	srv, _, c, clientIP := newDNSTestServer(t, []string{first, clean})
	pkt := buildUDPIPv4Packet(clientIP, srv.gateway, 40000, 53, query)
	if err := srv.handleClientPacket(c, clientIP, pkt); err != nil {
		t.Fatalf("handleClientPacket: %v", err)
	}
	select {
	case got := <-c.send:
		verifyIPv4UDP(t, got)
		payload := got[28:]
		if payload[2]&0x02 != 0 {
			t.Fatal("client got a truncated reply although the next upstream had a clean answer")
		}
		if ip := net.IP(payload[len(payload)-4:]); !ip.Equal(net.IPv4(1, 1, 1, 1)) {
			t.Fatalf("answer = %s, want 1.1.1.1 from the second upstream", ip)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the next-upstream DNS reply")
	}
}

// TestDNSProxyTruncatedUDPNoCleanAnswerReturnsTruncated: when no upstream or
// DoH yields a complete answer, the truncated UDP reply is still returned so
// the client can retry over TCP itself.
func TestDNSProxyTruncatedUDPNoCleanAnswerReturnsTruncated(t *testing.T) {
	query := buildTestDNSQuery(0x9999, "big.example.com", 16)
	only := startUDPAndTCPUpstream(t,
		func(q []byte) []byte { return buildTestTruncatedReply(q) },
		func(q []byte) []byte { return buildTestDNSReply(q, net.IPv4(10, 10, 34, 36)) })
	srv, _, c, clientIP := newDNSTestServer(t, []string{only})
	// No DoH answer may rescue this lookup: point DoH at a closed local port.
	srv.dohEndpoints = []string{"http://127.0.0.1:1/dns-query"}
	pkt := buildUDPIPv4Packet(clientIP, srv.gateway, 40000, 53, query)
	if err := srv.handleClientPacket(c, clientIP, pkt); err != nil {
		t.Fatalf("handleClientPacket: %v", err)
	}
	select {
	case got := <-c.send:
		verifyIPv4UDP(t, got)
		if payload := got[28:]; payload[2]&0x02 == 0 {
			t.Fatalf("reply should be the truncated UDP answer when nothing cleaner exists: %x", payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the truncated DNS reply")
	}
}
