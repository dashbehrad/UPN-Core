//go:build linux

package servervpn

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// tcpDNSFrame returns an IPv4/TCP packet from 10.88.0.2:40000 to the gateway
// port 53 with the given TCP flags and payload.
func tcpDNSFrame(flags byte, payload []byte) []byte {
	tcp := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(tcp[0:2], 40000)
	binary.BigEndian.PutUint16(tcp[2:4], 53)
	binary.BigEndian.PutUint32(tcp[4:8], 1)
	binary.BigEndian.PutUint32(tcp[8:12], 0)
	tcp[12] = 5 << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[20:], payload)
	pkt := make([]byte, 20+len(tcp))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 6
	copy(pkt[12:16], []byte{10, 88, 0, 2})
	copy(pkt[16:20], []byte{10, 88, 0, 1})
	binary.BigEndian.PutUint16(pkt[10:12], ipv4HeaderChecksum(pkt[:20]))
	copy(pkt[20:], tcp)
	return pkt
}

// TestGatewayTCPDNSListenerServesQueries: TCP DNS to the gateway is answered
// by a listener on the gateway address with length-prefixed messages
// (review M4). Before the fix every TCP/53 packet to the gateway was dropped.
func TestGatewayTCPDNSListenerServesQueries(t *testing.T) {
	up := startFakeUDPUpstream(t, func(query []byte) []byte {
		return buildTestDNSReply(query, net.IPv4(93, 184, 216, 34))
	})
	srv, _, _, _ := newDNSTestServer(t, []string{up})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	l := &dnsTCPListener{ln: ln, server: srv, closed: make(chan struct{})}
	srv.tcpDNS.Store(l)
	go l.serve()
	t.Cleanup(func() { srv.Close() })

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp dns: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	for i := 0; i < 2; i++ {
		q := buildTestDNSQuery(uint16(0x2200+i), "tcp.example.com", 1)
		out := make([]byte, 2+len(q))
		binary.BigEndian.PutUint16(out[:2], uint16(len(q)))
		copy(out[2:], q)
		if _, err := conn.Write(out); err != nil {
			t.Fatalf("write query %d: %v", i, err)
		}
		var lb [2]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			t.Fatalf("read length %d: %v", i, err)
		}
		reply := make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := io.ReadFull(conn, reply); err != nil {
			t.Fatalf("read reply %d: %v", i, err)
		}
		if binary.BigEndian.Uint16(reply[0:2]) != uint16(0x2200+i) {
			t.Fatalf("reply %d has id %#x", i, binary.BigEndian.Uint16(reply[0:2]))
		}
		if len(reply) <= len(q) {
			t.Fatalf("reply %d has no answer: %d bytes", i, len(reply))
		}
	}
}

// TestGatewayTCPDNSRouting: TCP/53 packets to the gateway are handed to the
// TUN device (where the listener lives) when the listener is running, and are
// dropped when it is not, so they never leak to the host.
func TestGatewayTCPDNSRouting(t *testing.T) {
	srv, ft, c, clientIP := newDNSTestServer(t, []string{"127.0.0.1:1"})
	pkt := tcpDNSFrame(0x02, nil) // SYN

	// No listener: dropped, never written to the TUN device.
	if err := srv.handleClientPacket(c, clientIP, pkt); err != nil {
		t.Fatalf("handleClientPacket: %v", err)
	}
	select {
	case got := <-ft.written:
		t.Fatalf("TCP DNS leaked to TUN without a listener: %d bytes", len(got))
	case <-time.After(100 * time.Millisecond):
	}

	// With a listener: the packet is written to the TUN device, bypassing the
	// egress policy (the gateway is not a public destination).
	srv.tcpDNS.Store(&dnsTCPListener{ln: &fakeListener{}, server: srv, closed: make(chan struct{})})
	if err := srv.handleClientPacket(c, clientIP, pkt); err != nil {
		t.Fatalf("handleClientPacket: %v", err)
	}
	select {
	case got := <-ft.written:
		if len(got) != len(pkt) {
			t.Fatalf("written packet %d bytes, want %d", len(got), len(pkt))
		}
	case <-time.After(time.Second):
		t.Fatal("TCP DNS to the gateway was not written to the TUN device")
	}
}

// fakeListener satisfies net.Listener without accepting anything.
type fakeListener struct{}

func (fakeListener) Accept() (net.Conn, error) { select {} }
func (fakeListener) Close() error              { return nil }
func (fakeListener) Addr() net.Addr            { return &net.TCPAddr{} }

// TestDNSReplyMatchesQuestion: a reply is only accepted when its ID, QR bit
// and question (name case-insensitively, type, class) match the query
// (review L4).
func TestDNSReplyMatchesQuestion(t *testing.T) {
	q := buildTestDNSQuery(0x1234, "www.example.com", 1)
	good := buildTestDNSReply(q, net.IPv4(1, 2, 3, 4))
	if !dnsReplyMatches(q, good) {
		t.Fatal("matching reply rejected")
	}
	// Different question name, same ID.
	other := buildTestDNSQuery(0x1234, "evil.example.com", 1)
	if dnsReplyMatches(q, buildTestDNSReply(other, net.IPv4(1, 2, 3, 4))) {
		t.Fatal("reply for another name accepted")
	}
	// Different qtype.
	if dnsReplyMatches(q, buildTestDNSReply(buildTestDNSQuery(0x1234, "www.example.com", 28), net.IPv4(1, 2, 3, 4))) {
		t.Fatal("reply for another qtype accepted")
	}
	// Different ID.
	if dnsReplyMatches(q, buildTestDNSReply(buildTestDNSQuery(0x9999, "www.example.com", 1), net.IPv4(1, 2, 3, 4))) {
		t.Fatal("reply with another ID accepted")
	}
	// Case-insensitive name match.
	upper := append([]byte(nil), good...)
	copy(upper[13:], strings.ToUpper("www"))
	if !dnsReplyMatches(q, upper) {
		t.Fatal("reply with upper-case question name rejected")
	}
	// QR clear (a query, not a reply).
	notReply := append([]byte(nil), good...)
	notReply[2] &^= 0x80
	if dnsReplyMatches(q, notReply) {
		t.Fatal("datagram without QR accepted as a reply")
	}
}

// TestExchangeUDPIgnoresMismatchedReplies: a stray or spoofed datagram that
// arrives before the real answer is skipped and the real answer is returned
// (review L4).
func TestExchangeUDPIgnoresMismatchedReplies(t *testing.T) {
	query := buildTestDNSQuery(0x4321, "real.example.com", 1)
	wrongQuestion := buildTestDNSReply(buildTestDNSQuery(0x4321, "spoof.example.com", 1), net.IPv4(6, 6, 6, 6))
	good := buildTestDNSReply(query, net.IPv4(93, 184, 216, 34))

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 4096)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if binary.BigEndian.Uint16(buf[:2]) != 0x4321 {
			return
		}
		_, _ = pc.WriteTo(wrongQuestion, addr)
		time.Sleep(20 * time.Millisecond)
		_, _ = pc.WriteTo(good, addr)
		_ = n
	}()

	got, err := exchangeUDP(pc.LocalAddr().String(), query, time.Second)
	if err != nil {
		t.Fatalf("exchangeUDP: %v", err)
	}
	if string(got) != string(good) {
		t.Fatalf("exchangeUDP returned the mismatched datagram (%d bytes)", len(got))
	}
}

// TestDNSProxyPerClientCap: one client cannot use more than its share of DNS
// slots, while another client still gets through (review L2).
func TestDNSProxyPerClientCap(t *testing.T) {
	// An upstream that never answers keeps the first query's slot occupied.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer pc.Close()
	srv, _, c, clientIP := newDNSTestServer(t, []string{pc.LocalAddr().String()})
	srv.dnsTimeout = 400 * time.Millisecond
	srv.dohEndpoints = []string{"http://127.0.0.1:1/dns-query"}
	c.dnsSem = make(chan struct{}, 1)
	// A second client with its own slot.
	otherIP := [4]byte{10, 88, 0, 3}
	other := &rawClient{send: make(chan []byte, 8), done: make(chan struct{}), dnsSem: make(chan struct{}, 1)}
	srv.clients[otherIP] = other

	q1 := buildUDPIPv4Packet(clientIP, srv.gateway, 40000, 53, buildTestDNSQuery(1, "a.example.com", 1))
	q2 := buildUDPIPv4Packet(clientIP, srv.gateway, 40001, 53, buildTestDNSQuery(2, "b.example.com", 1))
	if err := srv.handleClientPacket(c, clientIP, q1); err != nil {
		t.Fatalf("handleClientPacket: %v", err)
	}
	if err := srv.handleClientPacket(c, clientIP, q2); err != nil {
		t.Fatalf("handleClientPacket: %v", err)
	}
	if n := len(c.dnsSem); n != 1 {
		t.Fatalf("client holds %d DNS slots, want 1 (second query must be dropped)", n)
	}
	// The other client is not affected.
	q3 := buildUDPIPv4Packet(otherIP, srv.gateway, 40002, 53, buildTestDNSQuery(3, "c.example.com", 1))
	if err := srv.handleClientPacket(other, otherIP, q3); err != nil {
		t.Fatalf("handleClientPacket other: %v", err)
	}
	if n := len(other.dnsSem); n != 1 {
		t.Fatalf("other client holds %d DNS slots, want 1", n)
	}
	// Slots are released when the upstream times out.
	waitCounter(t, "dns slots released", func() bool { return len(c.dnsSem) == 0 && len(other.dnsSem) == 0 && len(srv.dnsSem) == 0 })
}

// TestDNSMaxReplyBytesDerivedFromMTU: the UDP reply limit follows the tunnel
// MTU instead of a fixed 1232 bytes (review L3).
func TestDNSMaxReplyBytesDerivedFromMTU(t *testing.T) {
	srv := &RawServer{cfg: Config{MTU: 1100}}
	if got := srv.dnsMaxReplyBytesFor(); got != 1100-28 {
		t.Fatalf("MTU 1100: limit = %d, want %d", got, 1100-28)
	}
	srv.cfg.MTU = 576
	if got := srv.dnsMaxReplyBytesFor(); got != 576-28 {
		t.Fatalf("MTU 576: limit = %d, want %d", got, 576-28)
	}
	srv.cfg.MTU = 400
	if got := srv.dnsMaxReplyBytesFor(); got != 512 {
		t.Fatalf("MTU 400: limit = %d, want the 512 floor", got)
	}
	// A 1400-byte reply is truncated for MTU 1100 even when the client
	// advertised a 4096-byte EDNS0 buffer.
	query := buildTestDNSQuery(0x1111, "big.example.com", 1)
	query = append(query, 0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0) // OPT, 4096
	reply := make([]byte, 1400)
	copy(reply, query[:12])
	reply[2] = 0x81
	reply[3] = 0x80
	got := limitDNSReplyMTU(query, reply, 1100-28)
	if len(got) > 1100-28 {
		t.Fatalf("reply %d bytes exceeds the tunnel limit %d", len(got), 1100-28)
	}
	if got[2]&0x02 == 0 {
		t.Fatal("truncated reply must set the TC bit")
	}
}

// TestDNSInputRuleArgs: the INPUT accept rule is scoped to the tunnel
// interface, the gateway address and TCP port 53 (review M4).
func TestDNSInputRuleArgs(t *testing.T) {
	got := strings.Join(dnsInputIptablesArgs("-I", "upn-srv0", "10.88.0.1"), " ")
	want := "-t filter -I INPUT 1 -i upn-srv0 -d 10.88.0.1/32 -p tcp --dport 53 -j ACCEPT"
	if got != want {
		t.Fatalf("iptables args = %q, want %q", got, want)
	}
	check := strings.Join(dnsInputIptablesArgs("-C", "upn-srv0", "10.88.0.1"), " ")
	if strings.Contains(check, " 1 ") {
		t.Fatalf("check form must not carry the insert position: %q", check)
	}
	nft := nftDNSInputRules("upn-srv0", "10.88.0.1")
	last := strings.Join(nft[len(nft)-1], " ")
	for _, part := range []string{"iifname", `"upn-srv0"`, "10.88.0.1", "tcp", "dport", "53", "accept"} {
		if !strings.Contains(last, part) {
			t.Fatalf("nft rule %q missing %q", last, part)
		}
	}
}
