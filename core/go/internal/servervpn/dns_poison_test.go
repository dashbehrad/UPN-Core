//go:build linux

package servervpn

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// appendTestAnswer appends one answer record (name pointer to the question)
// of the given type with raw rdata to reply.
func appendTestAnswer(reply []byte, rtype uint16, rdata []byte) []byte {
	reply = append(reply, 0xc0, 0x0c)
	var t [2]byte
	binary.BigEndian.PutUint16(t[:], rtype)
	reply = append(reply, t[:]...)
	reply = append(reply, 0, 1)        // CLASS IN
	reply = append(reply, 0, 0, 0, 60) // TTL
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(rdata)))
	reply = append(reply, l[:]...)
	reply = append(reply, rdata...)
	return reply
}

// buildTestDNSReplyOf builds a reply to query carrying the given typed answers.
func buildTestDNSReplyOf(query []byte, answers ...struct {
	rtype uint16
	rdata []byte
}) []byte {
	reply := make([]byte, len(query))
	copy(reply, query)
	reply[2] = 0x81 // QR, RD
	reply[3] = 0x80 // RA, NOERROR
	binary.BigEndian.PutUint16(reply[6:8], uint16(len(answers)))
	for _, a := range answers {
		reply = appendTestAnswer(reply, a.rtype, a.rdata)
	}
	return reply
}

func aAnswer(ip net.IP) struct {
	rtype uint16
	rdata []byte
} {
	return struct {
		rtype uint16
		rdata []byte
	}{1, ip.To4()}
}

func aaaaAnswer(ip net.IP) struct {
	rtype uint16
	rdata []byte
} {
	return struct {
		rtype uint16
		rdata []byte
	}{28, ip.To16()}
}

func cnameAnswer(name string) struct {
	rtype uint16
	rdata []byte
} {
	rdata := make([]byte, 0, len(name)+2)
	for _, label := range splitLabels(name) {
		rdata = append(rdata, byte(len(label)))
		rdata = append(rdata, label...)
	}
	rdata = append(rdata, 0)
	return struct {
		rtype uint16
		rdata []byte
	}{5, rdata}
}

func splitLabels(name string) []string {
	var out []string
	start := 0
	for i := 0; i < len(name); i++ {
		if name[i] == '.' {
			out = append(out, name[start:i])
			start = i + 1
		}
	}
	return append(out, name[start:])
}

// TestDNSReplyPoisonedDetectsBlockPageAnswers: the block-page addresses in A
// and AAAA answers are flagged; ordinary public answers, other private
// addresses (a local resolver's own records) and empty/truncated replies are
// not.
func TestDNSReplyPoisonedDetectsBlockPageAnswers(t *testing.T) {
	query := buildTestDNSQuery(0x1111, "blocked.example.com", 1)
	poisonedV4 := []net.IP{
		net.IPv4(10, 10, 34, 36),
		net.IPv4(10, 10, 34, 1),
		net.IPv4(0, 0, 0, 0),
		net.IPv4(127, 0, 0, 1),
		net.IPv4(198, 18, 0, 1),
		net.IPv4(198, 19, 255, 254),
	}
	for _, ip := range poisonedV4 {
		reply := buildTestDNSReply(query, ip)
		if !dnsReplyPoisoned(reply) {
			t.Fatalf("A %s not flagged as poisoned", ip)
		}
	}
	cleanV4 := []net.IP{
		net.IPv4(64, 233, 160, 6),
		net.IPv4(198, 20, 0, 1),
		net.IPv4(10, 88, 0, 5),
		net.IPv4(10, 10, 33, 36),
	}
	for _, ip := range cleanV4 {
		reply := buildTestDNSReply(query, ip)
		if dnsReplyPoisoned(reply) {
			t.Fatalf("A %s wrongly flagged as poisoned", ip)
		}
	}
	poisonedV6 := []net.IP{
		net.IPv6unspecified,
		net.IPv6loopback,
		net.ParseIP("::ffff:10.10.34.36"),
		net.ParseIP("::ffff:0.0.0.0"),
	}
	for _, ip := range poisonedV6 {
		reply := buildTestDNSReplyOf(query, aaaaAnswer(ip))
		if !dnsReplyPoisoned(reply) {
			t.Fatalf("AAAA %s not flagged as poisoned", ip)
		}
	}
	if reply := buildTestDNSReplyOf(query, aaaaAnswer(net.ParseIP("2606:4700:4700::1111"))); dnsReplyPoisoned(reply) {
		t.Fatal("clean AAAA answer wrongly flagged as poisoned")
	}
	// A poisoned answer behind a CNAME is still found (the CNAME record has
	// to be skipped by its RDLENGTH, not its name length).
	cnameThenPoison := buildTestDNSReplyOf(query,
		cnameAnswer("blocked.example.com.cdn.example.net"),
		aAnswer(net.IPv4(10, 10, 34, 36)))
	if !dnsReplyPoisoned(cnameThenPoison) {
		t.Fatal("poisoned A answer after a CNAME not flagged")
	}
	cnameThenClean := buildTestDNSReplyOf(query,
		cnameAnswer("blocked.example.com.cdn.example.net"),
		aAnswer(net.IPv4(64, 233, 160, 6)))
	if dnsReplyPoisoned(cnameThenClean) {
		t.Fatal("clean A answer after a CNAME wrongly flagged")
	}
	// NODATA and truncated replies carry no answer to judge.
	if dnsReplyPoisoned(buildTestDNSReply(query)) {
		t.Fatal("empty reply flagged as poisoned")
	}
	if dnsReplyPoisoned(buildTestTruncatedReply(query)) {
		t.Fatal("truncated reply flagged as poisoned")
	}
	if dnsReplyPoisoned([]byte{1, 2, 3}) {
		t.Fatal("short buffer flagged as poisoned")
	}
}

// startFakeTCPOn serves DNS-over-TCP on an explicit address (so UDP and TCP
// can share one port, as they do on a real resolver).
func startFakeTCPOn(t *testing.T, addr string, handler func(query []byte) []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen tcp %s: %v", addr, err)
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
}

// startUDPAndTCPUpstream binds a UDP socket and a TCP listener on the same
// loopback port, answering with the given handlers.
func startUDPAndTCPUpstream(t *testing.T, udpHandler, tcpHandler func(query []byte) []byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	addr := pc.LocalAddr().String()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if reply := udpHandler(append([]byte(nil), buf[:n]...)); reply != nil {
				_, _ = pc.WriteTo(reply, from)
			}
		}
	}()
	if tcpHandler != nil {
		startFakeTCPOn(t, addr, tcpHandler)
	}
	return addr
}

// TestDNSProxyPoisonedUDPFallsBackToTCP: the upstream's UDP answer is a block
// page (10.10.34.36) but the same upstream over TCP returns the real address;
// the proxy must return the TCP answer.
func TestDNSProxyPoisonedUDPFallsBackToTCP(t *testing.T) {
	query := buildTestDNSQuery(0x2222, "blocked.example.com", 1)
	var tcpHits atomic.Int32
	upstream := startUDPAndTCPUpstream(t,
		func(q []byte) []byte { return buildTestDNSReply(q, net.IPv4(10, 10, 34, 36)) },
		func(q []byte) []byte {
			tcpHits.Add(1)
			return buildTestDNSReply(q, net.IPv4(64, 233, 160, 6))
		})
	srv, _, c, clientIP := newDNSTestServer(t, []string{upstream})
	pkt := buildUDPIPv4Packet(clientIP, srv.gateway, 40000, 53, query)
	if err := srv.handleClientPacket(c, clientIP, pkt); err != nil {
		t.Fatalf("handleClientPacket: %v", err)
	}
	select {
	case got := <-c.send:
		verifyIPv4UDP(t, got)
		payload := got[28:]
		if binary.BigEndian.Uint16(payload[0:2]) != 0x2222 {
			t.Fatalf("DNS id mismatch")
		}
		if got := payload[len(payload)-4:]; !net.IP(got).Equal(net.IPv4(64, 233, 160, 6)) {
			t.Fatalf("answer = %s, want the clean TCP answer 64.233.160.6 (block page leaked)", net.IP(got))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the TCP-fallback DNS reply")
	}
	if tcpHits.Load() == 0 {
		t.Fatal("poisoned UDP answer did not trigger a TCP retry")
	}
}

// TestDNSProxyPoisonedUpstreamFallsBackToNextUpstream: the first upstream is
// poisoned on both UDP and TCP; the proxy must not forward that block page and
// must ask the next upstream, whose clean answer is returned.
func TestDNSProxyPoisonedUpstreamFallsBackToNextUpstream(t *testing.T) {
	query := buildTestDNSQuery(0x3333, "blocked.example.com", 1)
	var firstTCP atomic.Int32
	poisoned := startUDPAndTCPUpstream(t,
		func(q []byte) []byte { return buildTestDNSReply(q, net.IPv4(10, 10, 34, 36)) },
		func(q []byte) []byte {
			firstTCP.Add(1)
			return buildTestDNSReply(q, net.IPv4(10, 10, 34, 36))
		})
	clean := startFakeUDPUpstream(t, func(q []byte) []byte {
		return buildTestDNSReply(q, net.IPv4(1, 1, 1, 1))
	})
	srv, _, c, clientIP := newDNSTestServer(t, []string{poisoned, clean})
	pkt := buildUDPIPv4Packet(clientIP, srv.gateway, 40000, 53, query)
	if err := srv.handleClientPacket(c, clientIP, pkt); err != nil {
		t.Fatalf("handleClientPacket: %v", err)
	}
	select {
	case got := <-c.send:
		verifyIPv4UDP(t, got)
		payload := got[28:]
		if binary.BigEndian.Uint16(payload[0:2]) != 0x3333 {
			t.Fatalf("DNS id mismatch")
		}
		if got := payload[len(payload)-4:]; !net.IP(got).Equal(net.IPv4(1, 1, 1, 1)) {
			t.Fatalf("answer = %s, want the clean second upstream's answer 1.1.1.1", net.IP(got))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the next-upstream DNS reply")
	}
	if firstTCP.Load() == 0 {
		t.Fatal("poisoned UDP answer did not trigger a TCP retry on the first upstream")
	}
}

// TestDNSProxyCleanUDPAnswerDoesNotTouchTCP: a normal answer is returned
// straight from UDP; no TCP connection is opened to the upstream.
func TestDNSProxyCleanUDPAnswerDoesNotTouchTCP(t *testing.T) {
	query := buildTestDNSQuery(0x4444, "example.com", 1)
	var tcpHits atomic.Int32
	upstream := startUDPAndTCPUpstream(t,
		func(q []byte) []byte { return buildTestDNSReply(q, net.IPv4(93, 184, 215, 14)) },
		func(q []byte) []byte {
			tcpHits.Add(1)
			return buildTestDNSReply(q, net.IPv4(93, 184, 215, 14))
		})
	srv, _, c, clientIP := newDNSTestServer(t, []string{upstream})
	pkt := buildUDPIPv4Packet(clientIP, srv.gateway, 40000, 53, query)
	if err := srv.handleClientPacket(c, clientIP, pkt); err != nil {
		t.Fatalf("handleClientPacket: %v", err)
	}
	select {
	case got := <-c.send:
		verifyIPv4UDP(t, got)
		payload := got[28:]
		if got := payload[len(payload)-4:]; !net.IP(got).Equal(net.IPv4(93, 184, 215, 14)) {
			t.Fatalf("answer = %s, want 93.184.215.14", net.IP(got))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the clean UDP DNS reply")
	}
	// Give a stray TCP dial a moment to show up if one were made.
	time.Sleep(100 * time.Millisecond)
	if n := tcpHits.Load(); n != 0 {
		t.Fatalf("clean UDP answer opened %d TCP connection(s) to the upstream", n)
	}
}

// TestDNSProxyPoisonedDoHSkipped: when plain DNS is unreachable and the first
// DoH endpoint returns a block-page answer, the next DoH endpoint is used.
func TestDNSProxyPoisonedDoHSkipped(t *testing.T) {
	query := buildTestDNSQuery(0x5555, "blocked.example.com", 1)
	var firstHits atomic.Int32
	poisonedDoH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		firstHits.Add(1)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildTestDNSReply(body, net.IPv4(10, 10, 34, 36)))
	}))
	defer poisonedDoH.Close()
	cleanDoH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildTestDNSReply(body, net.IPv4(64, 233, 160, 6)))
	}))
	defer cleanDoH.Close()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	deadAddr := pc.LocalAddr().String()
	_ = pc.Close()

	srv, _, c, clientIP := newDNSTestServer(t, []string{deadAddr})
	srv.dohEndpoints = []string{poisonedDoH.URL, cleanDoH.URL}
	pkt := buildUDPIPv4Packet(clientIP, srv.gateway, 40000, 53, query)
	if err := srv.handleClientPacket(c, clientIP, pkt); err != nil {
		t.Fatalf("handleClientPacket: %v", err)
	}
	select {
	case got := <-c.send:
		verifyIPv4UDP(t, got)
		payload := got[28:]
		if got := payload[len(payload)-4:]; !net.IP(got).Equal(net.IPv4(64, 233, 160, 6)) {
			t.Fatalf("answer = %s, want the clean DoH endpoint's answer 64.233.160.6", net.IP(got))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for the DoH DNS reply")
	}
	if firstHits.Load() == 0 {
		t.Fatal("first DoH endpoint was never asked")
	}
}
