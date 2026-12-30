//go:build linux

package servervpn

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// In-tunnel DNS proxy.
//
// upnd advertises the tunnel gateway address (for example 10.88.0.1) as the
// DNS server in the tunnel session config. The Android client installs that
// address on the VPN interface, so every DNS query the phone makes is sent
// into the tunnel. RawServer intercepts those queries before the egress policy
// check and forwards them to the server's own upstream resolvers (UDP first,
// then TCP for truncated answers, then DNS-over-HTTPS as a last resort).
//
// This removes two failure modes that made the client report
// "Handshake only":
//   - a carrier that hijacks DNS for the VPN interface or returns a block
//     address (10.10.34.36) for popular hostnames, and
//   - relying on kernel NAT forwarding of UDP/53 to whatever resolver the
//     host happens to use, which breaks when the host is behind a filtered or
//     non-forwarding network.
const (
	dnsDefaultUpstream   = "9.9.9.9"
	dnsFallbackUpstream  = "1.1.1.1"
	dnsDefaultTimeout    = 3 * time.Second
	dnsDefaultDoHTimeout = 4 * time.Second
	dnsMaxInflight       = 64
	// dnsMaxInflightPerClient caps one client's share of the DNS slots so a
	// single client cannot starve everyone else (review L2).
	dnsMaxInflightPerClient = 8
	// dnsReplyHardCap is the largest UDP reply ever built, whatever the MTU
	// (review L3: the real limit is derived from cfg.MTU, see
	// dnsMaxReplyBytesFor).
	dnsReplyHardCap = 1232
)

// defaultDoHEndpoints are tried in order when every plain resolver fails.
var defaultDoHEndpoints = []string{
	"https://dns.quad9.net/dns-query",
	"https://cloudflare-dns.com/dns-query",
	"https://dns.google/dns-query",
}

func (s *RawServer) dnsUpstreamTimeout() time.Duration {
	if s.dnsTimeout > 0 {
		return s.dnsTimeout
	}
	return dnsDefaultTimeout
}

func (s *RawServer) dohClientTimeout() time.Duration {
	if s.dohTimeout > 0 {
		return s.dohTimeout
	}
	return dnsDefaultDoHTimeout
}

func (s *RawServer) dohURLs() []string {
	if len(s.dohEndpoints) > 0 {
		return s.dohEndpoints
	}
	return defaultDoHEndpoints
}

// normalizeDNSUpstreams filters the configured resolvers down to usable
// addresses, appends the legacy single DNS value when it is usable and falls
// back to public resolvers when nothing usable is configured. Entries may be
// "ip" or "ip:port" (the latter is used by tests and local resolvers).
func normalizeDNSUpstreams(list []string, legacy string) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, len(list)+2)
	add := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, r := range list {
		s := strings.TrimSpace(r)
		if s == "" {
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			if !usablePublicResolverIP(ip) {
				log.Printf("upn: ignoring unusable DNS upstream %q for the in-tunnel DNS proxy", r)
				continue
			}
			add(ip.String())
			continue
		}
		if host, _, err := net.SplitHostPort(s); err == nil && host != "" {
			add(s)
		}
	}
	if ip := net.ParseIP(strings.TrimSpace(legacy)); ip != nil && usablePublicResolverIP(ip) {
		add(ip.String())
	}
	if len(out) == 0 {
		add(dnsDefaultUpstream)
		add(dnsFallbackUpstream)
	}
	return out
}

func usablePublicResolverIP(ip net.IP) bool {
	return !(ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast())
}

// dnsUpstreamAddr turns "1.1.1.1" into "1.1.1.1:53" and keeps "ip:port" as is.
func dnsUpstreamAddr(upstream string) string {
	if _, _, err := net.SplitHostPort(upstream); err == nil {
		return upstream
	}
	return net.JoinHostPort(upstream, "53")
}

// tryHandleDNSQuery answers a DNS query addressed to the tunnel gateway
// locally. It returns true when the packet was consumed (answered or dropped)
// and must not be forwarded to the TUN device.
func (s *RawServer) tryHandleDNSQuery(c *rawClient, assigned [4]byte, pkt []byte, dst [4]byte) bool {
	if s.gatewayDNS == "" || dst != s.gateway || c == nil {
		return false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return false
	}
	switch pkt[9] {
	case 17: // UDP
	case 6: // TCP
		// TCP DNS to the gateway is served by a real socket bound on the
		// gateway address (review M4): the packet is written to the TUN
		// device and the host TCP stack answers. Only when that listener is
		// not running is the packet dropped here, so it never leaks to the
		// host unresolved.
		if len(pkt) < ihl+4 || binary.BigEndian.Uint16(pkt[ihl+2:ihl+4]) != 53 {
			return false
		}
		return s.tcpDNS.Load() == nil
	default:
		return false
	}
	srcPort := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
	dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	if dstPort != 53 {
		return false
	}
	udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6]))
	if udpLen < 8 || ihl+udpLen > len(pkt) {
		return true
	}
	query := make([]byte, udpLen-8)
	copy(query, pkt[ihl+8:ihl+udpLen])
	if !validDNSQuery(query) {
		return true
	}

	// The tunnel only carries IPv4, so answer AAAA queries with an empty
	// NOERROR/NODATA reply instead of handing the client IPv6 addresses it
	// cannot reach (the client routes IPv6 into a sink).
	if qtype, ok := dnsQueryType(query); ok && qtype == 28 {
		if resp := buildDNSNoData(query); resp != nil {
			select {
			case c.send <- buildUDPIPv4Packet(s.gateway, assigned, 53, srcPort, resp):
			default:
			}
		}
		return true
	}

	if s.dnsSem == nil {
		log.Printf("upn: dns proxy not initialised, dropping query from %s", FormatIPv4(assigned))
		return true
	}
	// Per-client cap first (review L2), then the global one (review H7).
	if c.dnsSem != nil {
		select {
		case c.dnsSem <- struct{}{}:
		default:
			log.Printf("upn: dns proxy busy for %s, dropping query", FormatIPv4(assigned))
			return true
		}
	}
	select {
	case s.dnsSem <- struct{}{}:
	default:
		if c.dnsSem != nil {
			<-c.dnsSem
		}
		log.Printf("upn: dns proxy busy, dropping query from %s", FormatIPv4(assigned))
		return true
	}
	go func() {
		defer func() {
			<-s.dnsSem
			if c.dnsSem != nil {
				<-c.dnsSem
			}
		}()
		reply, err := s.exchangeDNS(query)
		if err != nil {
			log.Printf("upn: dns proxy upstream failure for %s: %v", FormatIPv4(assigned), err)
			return
		}
		reply = limitDNSReplyMTU(query, reply, s.dnsMaxReplyBytesFor())
		resp := buildUDPIPv4Packet(s.gateway, assigned, 53, srcPort, reply)
		select {
		case c.send <- resp:
		default:
		}
	}()
	return true
}

// dnsMaxReplyBytesFor is the largest UDP payload that fits one packet on the
// tunnel: MTU minus the IPv4 and UDP headers (review L3).
func (s *RawServer) dnsMaxReplyBytesFor() int {
	m := s.cfg.MTU - 20 - 8
	if m < 512 {
		m = 512
	}
	if m > 4096 {
		m = 4096
	}
	return m
}

// exchangeDNS forwards query to the configured upstreams. Each upstream is
// tried over UDP; truncated answers, poisoned answers (a block page instead of
// the real record) and UDP failures fall back to TCP on the same upstream; a
// poisoned TCP answer is not forwarded either and the next upstream is tried.
// If every upstream fails, DNS-over-HTTPS is tried last, and a poisoned DoH
// answer is rejected like a poisoned plain-DNS answer. A truncated UDP answer
// whose TCP retry fails or is poisoned is not handed to the client while any
// other upstream or DoH can still answer; it is only returned as a last
// resort (the client then retries over TCP itself).
func (s *RawServer) exchangeDNS(query []byte) ([]byte, error) {
	upstreams := s.dnsUpstreams
	if len(upstreams) == 0 {
		upstreams = []string{dnsDefaultUpstream}
	}
	timeout := s.dnsUpstreamTimeout()
	var lastErr error
	// truncated keeps the first truncated UDP reply seen, returned only if no
	// upstream or DoH yields a clean, complete answer.
	var truncated []byte
	for _, up := range upstreams {
		reply, err := exchangeUDP(up, query, timeout)
		if err == nil && len(reply) > 0 {
			if dnsReplyPoisoned(reply) {
				// A blocked domain is often answered on UDP with a forged
				// address (block page / sinkhole); the same upstream over TCP
				// is not touched by the on-path filter, so ask it there.
				if tcpReply, terr := exchangeTCP(up, query, timeout); terr == nil && len(tcpReply) > 0 && !dnsReplyPoisoned(tcpReply) {
					return tcpReply, nil
				}
				lastErr = fmt.Errorf("%s: poisoned DNS reply", up)
				continue
			}
			if !dnsTruncated(reply) {
				return reply, nil
			}
			// A truncated UDP answer carries no usable records: ask the same
			// upstream over TCP, and when that fails or is poisoned move on
			// to the next upstream / DoH instead of returning it.
			if tcpReply, terr := exchangeTCP(up, query, timeout); terr == nil && len(tcpReply) > 0 && !dnsReplyPoisoned(tcpReply) {
				return tcpReply, nil
			}
			if truncated == nil {
				truncated = reply
			}
			lastErr = fmt.Errorf("%s: truncated UDP reply with no clean TCP answer", up)
			continue
		}
		if err == nil {
			err = errors.New("empty reply")
		}
		lastErr = fmt.Errorf("%s: %w", up, err)
		if tcpReply, terr := exchangeTCP(up, query, timeout); terr == nil && len(tcpReply) > 0 && !dnsReplyPoisoned(tcpReply) {
			return tcpReply, nil
		}
	}
	if reply, err := s.exchangeDoH(query); err == nil && len(reply) > 0 {
		if !dnsReplyPoisoned(reply) {
			return reply, nil
		}
		if lastErr != nil {
			lastErr = fmt.Errorf("doh: poisoned DNS reply (last upstream: %v)", lastErr)
		} else {
			lastErr = errors.New("doh: poisoned DNS reply")
		}
	} else if err != nil {
		if lastErr != nil {
			lastErr = fmt.Errorf("doh: %w (last upstream: %v)", err, lastErr)
		} else {
			lastErr = fmt.Errorf("doh: %w", err)
		}
	}
	if truncated != nil {
		// No clean complete answer anywhere: hand back the truncated reply so
		// the client can retry over TCP itself.
		return truncated, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no DNS upstream configured")
	}
	return nil, lastErr
}

func exchangeUDP(upstream string, query []byte, timeout time.Duration) ([]byte, error) {
	conn, err := net.DialTimeout("udp", dnsUpstreamAddr(upstream), timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		reply := make([]byte, n)
		copy(reply, buf[:n])
		if !dnsReplyMatches(query, reply) {
			// Stray or spoofed datagram: keep waiting for the real answer
			// until the deadline instead of failing the lookup (review L4).
			continue
		}
		return reply, nil
	}
}

func exchangeTCP(upstream string, query []byte, timeout time.Duration) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", dnsUpstreamAddr(upstream), timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n < 12 {
		return nil, errors.New("short DNS reply")
	}
	reply := make([]byte, n)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, err
	}
	if !dnsReplyMatches(query, reply) {
		return nil, errors.New("mismatched DNS reply")
	}
	return reply, nil
}

func (s *RawServer) exchangeDoH(query []byte) ([]byte, error) {
	client := s.dohClient
	if client == nil {
		client = &http.Client{Timeout: s.dohClientTimeout()}
	}
	var lastErr error
	for _, ep := range s.dohURLs() {
		req, err := http.NewRequest(http.MethodPost, ep, bytes.NewReader(query))
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 65535))
		_ = resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("%s: status %d", ep, resp.StatusCode)
			continue
		}
		if !dnsReplyMatches(query, body) {
			lastErr = fmt.Errorf("%s: mismatched DNS reply", ep)
			continue
		}
		if dnsReplyPoisoned(body) {
			lastErr = fmt.Errorf("%s: poisoned DNS reply", ep)
			continue
		}
		return body, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no DoH endpoint configured")
	}
	return nil, lastErr
}

// validDNSQuery reports whether q looks like a standard DNS query.
func validDNSQuery(q []byte) bool {
	if len(q) < 12 || len(q) > 4096 {
		return false
	}
	flags := binary.BigEndian.Uint16(q[2:4])
	if flags&0x8000 != 0 { // QR: must be a query
		return false
	}
	if (flags>>11)&0x0f != 0 { // opcode: only standard queries
		return false
	}
	if binary.BigEndian.Uint16(q[4:6]) == 0 { // QDCOUNT
		return false
	}
	return true
}

// dnsReplyMatches reports whether reply answers query: the same ID, QR set,
// and the same question (name compared case-insensitively, type and class).
// A datagram that fails is stray or spoofed and is not accepted (review L4).
func dnsReplyMatches(query, reply []byte) bool {
	if len(reply) < 12 || len(query) < 12 {
		return false
	}
	if reply[0] != query[0] || reply[1] != query[1] {
		return false
	}
	if reply[2]&0x80 == 0 {
		return false
	}
	qEnd, qType, ok := dnsQuestion(query)
	if !ok {
		return false
	}
	rEnd, rType, rok := dnsQuestion(reply)
	if !rok {
		return false
	}
	if qType != rType {
		return false
	}
	// QCLASS is the two bytes before the end of the question.
	if query[qEnd-2] != reply[rEnd-2] || query[qEnd-1] != reply[rEnd-1] {
		return false
	}
	qn, ok := dnsQuestionName(query)
	if !ok {
		return false
	}
	rn, ok := dnsQuestionName(reply)
	if !ok {
		return false
	}
	return qn == rn
}

// dnsQuestionName returns the lower-cased dotted name of the first question.
// Compression pointers are not expected in a question section and are
// rejected.
func dnsQuestionName(msg []byte) (string, bool) {
	if len(msg) < 12 {
		return "", false
	}
	off := 12
	var b strings.Builder
	for {
		if off >= len(msg) {
			return "", false
		}
		l := int(msg[off])
		if l == 0 {
			return b.String(), true
		}
		if l&0xc0 != 0 || off+1+l > len(msg) {
			return "", false
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		for _, ch := range msg[off+1 : off+1+l] {
			if ch >= 'A' && ch <= 'Z' {
				ch += 'a' - 'A'
			}
			b.WriteByte(ch)
		}
		off += 1 + l
	}
}

func dnsTruncated(reply []byte) bool {
	return len(reply) >= 12 && reply[2]&0x02 != 0
}

// dnsReplyPoisoned reports whether reply carries an address that on-path DNS
// filters and captive portals use to block a domain: 10.10.34.0/24 (the
// Iranian block page), 0.0.0.0/8, 127.0.0.0/8 and 198.18.0.0/15 (benchmark
// range used by several filters), in A or AAAA answers (including
// IPv4-mapped IPv6). Only the answer section is inspected; the question and
// authority sections are skipped, compression pointers included.
func dnsReplyPoisoned(reply []byte) bool {
	if len(reply) < 12 {
		return false
	}
	qd := int(binary.BigEndian.Uint16(reply[4:6]))
	an := int(binary.BigEndian.Uint16(reply[6:8]))
	if an == 0 {
		return false
	}
	off := 12
	for i := 0; i < qd; i++ {
		next, ok := skipDNSName(reply, off)
		if !ok || next+4 > len(reply) {
			return false
		}
		off = next + 4
	}
	for i := 0; i < an; i++ {
		next, ok := skipDNSName(reply, off)
		if !ok || next+10 > len(reply) {
			return false
		}
		rtype := binary.BigEndian.Uint16(reply[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(reply[next+8 : next+10]))
		rdata := next + 10
		if rdlen < 0 || rdata+rdlen > len(reply) {
			return false
		}
		switch rtype {
		case 1: // A
			if rdlen == 4 && poisonedIPv4(net.IP(reply[rdata:rdata+4])) {
				return true
			}
		case 28: // AAAA
			if rdlen == 16 && poisonedIPv6(net.IP(reply[rdata:rdata+16])) {
				return true
			}
		}
		off = rdata + rdlen
	}
	return false
}

// poisonedIPv4 reports whether ip is an address DNS filters use to block a
// domain.
func poisonedIPv4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	switch {
	case v4[0] == 10 && v4[1] == 10 && v4[2] == 34:
		return true
	case v4[0] == 0, v4[0] == 127:
		return true
	case v4[0] == 198 && (v4[1] == 18 || v4[1] == 19):
		return true
	}
	return false
}

// poisonedIPv6 is poisonedIPv4 for AAAA answers: the unspecified and loopback
// addresses and IPv4-mapped poisoned addresses.
func poisonedIPv6(ip net.IP) bool {
	if len(ip) != net.IPv6len {
		return false
	}
	if ip.Equal(net.IPv6unspecified) || ip.Equal(net.IPv6loopback) {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		return poisonedIPv4(v4)
	}
	return false
}

// skipDNSName returns the offset just past a DNS name starting at off.
func skipDNSName(msg []byte, off int) (int, bool) {
	for {
		if off >= len(msg) {
			return 0, false
		}
		l := int(msg[off])
		if l == 0 {
			return off + 1, true
		}
		if l&0xc0 == 0xc0 {
			if off+2 > len(msg) {
				return 0, false
			}
			return off + 2, true
		}
		if l&0xc0 != 0 {
			return 0, false
		}
		off += 1 + l
		if off > len(msg) {
			return 0, false
		}
	}
}

// dnsQuestion returns the offset just past the first question and its type.
func dnsQuestion(q []byte) (end int, qtype uint16, ok bool) {
	if len(q) < 12 {
		return 0, 0, false
	}
	if binary.BigEndian.Uint16(q[4:6]) != 1 {
		return 0, 0, false
	}
	off, ok := skipDNSName(q, 12)
	if !ok || off+4 > len(q) {
		return 0, 0, false
	}
	return off + 4, binary.BigEndian.Uint16(q[off : off+2]), true
}

func dnsQueryType(q []byte) (uint16, bool) {
	_, qtype, ok := dnsQuestion(q)
	return qtype, ok
}

// buildDNSNoData returns a NOERROR/NODATA reply echoing the question.
func buildDNSNoData(query []byte) []byte {
	end, _, ok := dnsQuestion(query)
	if !ok {
		return nil
	}
	resp := make([]byte, end)
	copy(resp, query[:end])
	resp[2] = 0x81 // QR=1, RD=1
	resp[3] = 0x80 // RA=1, RCODE=NOERROR
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

// buildDNSTruncated returns a TC=1 reply carrying only the question so the
// client retries over TCP instead of receiving a half-cut record.
func buildDNSTruncated(query []byte) []byte {
	end, _, ok := dnsQuestion(query)
	if !ok {
		resp := make([]byte, 12)
		copy(resp, query[:12])
		resp[2] |= 0x82
		return resp
	}
	resp := make([]byte, end)
	copy(resp, query[:end])
	resp[2] = 0x83 // QR=1, TC=1, RD=1
	resp[3] = 0x80 // RA=1
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

// limitDNSReply trims replies that would not fit a single UDP datagram on the
// tunnel. Normal A/AAAA/HTTPS answers are far smaller than this limit.
func limitDNSReply(query, reply []byte) []byte {
	return limitDNSReplyMTU(query, reply, dnsReplyHardCap)
}

// limitDNSReplyMTU is limitDNSReply with an explicit maximum: the reply is
// cut down to the client's EDNS0 size, and never exceeds maxReply (the
// tunnel MTU minus the IP and UDP headers, review L3).
func limitDNSReplyMTU(query, reply []byte, maxReply int) []byte {
	max := 512
	if sz := clientEDNSUDPSize(query); sz > max {
		max = sz
	}
	if maxReply <= 0 {
		maxReply = dnsReplyHardCap
	}
	if max > maxReply {
		max = maxReply
	}
	if len(reply) <= max {
		return reply
	}
	return buildDNSTruncated(query)
}

// clientEDNSUDPSize returns the UDP payload size advertised by the client's
// EDNS0 OPT record, or 0 when the query has none.
func clientEDNSUDPSize(query []byte) int {
	if len(query) < 12 {
		return 0
	}
	qd := int(binary.BigEndian.Uint16(query[4:6]))
	an := int(binary.BigEndian.Uint16(query[6:8]))
	ns := int(binary.BigEndian.Uint16(query[8:10]))
	ar := int(binary.BigEndian.Uint16(query[10:12]))
	off := 12
	for i := 0; i < qd; i++ {
		var ok bool
		off, ok = skipDNSName(query, off)
		if !ok || off+4 > len(query) {
			return 0
		}
		off += 4
	}
	for i := 0; i < an+ns; i++ {
		var ok bool
		off, ok = skipDNSName(query, off)
		if !ok || off+10 > len(query) {
			return 0
		}
		rdlen := int(binary.BigEndian.Uint16(query[off+8 : off+10]))
		off += 10 + rdlen
		if off > len(query) {
			return 0
		}
	}
	for i := 0; i < ar; i++ {
		var ok bool
		off, ok = skipDNSName(query, off)
		if !ok || off+10 > len(query) {
			return 0
		}
		rtype := binary.BigEndian.Uint16(query[off : off+2])
		class := binary.BigEndian.Uint16(query[off+2 : off+4])
		rdlen := int(binary.BigEndian.Uint16(query[off+8 : off+10]))
		off += 10 + rdlen
		if off > len(query) {
			return 0
		}
		if rtype == 41 {
			return int(class)
		}
	}
	return 0
}

// buildUDPIPv4Packet wraps payload in an IPv4/UDP packet from src:srcPort to
// dst:dstPort with valid IPv4 header and UDP checksums.
func buildUDPIPv4Packet(src, dst [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	total := 20 + 8 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000) // DF
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipv4HeaderChecksum(pkt[:20]))
	udp := pkt[20:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))
	copy(udp[8:], payload)
	binary.BigEndian.PutUint16(udp[6:8], udpChecksum(src, dst, udp))
	return pkt
}

func ipv4HeaderChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	if len(hdr)%2 == 1 {
		sum += uint32(hdr[len(hdr)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func udpChecksum(src, dst [4]byte, udp []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(src[0:2])) + uint32(binary.BigEndian.Uint16(src[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dst[0:2])) + uint32(binary.BigEndian.Uint16(dst[2:4]))
	sum += uint32(17)
	sum += uint32(len(udp))
	for i := 0; i+1 < len(udp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(udp[i : i+2]))
	}
	if len(udp)%2 == 1 {
		sum += uint32(udp[len(udp)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	csum := ^uint16(sum)
	if csum == 0 {
		return 0xffff
	}
	return csum
}

// ---------------------------------------------------------------------------
// TCP DNS on the gateway address (review M4)

// dnsTCPListener serves DNS over TCP on the gateway address. Clients retry
// over TCP/53 when a UDP reply is truncated; the listener is a normal socket
// bound on the gateway address, and the server writes the client's TCP
// packets onto the shared TUN device, so the kernel's TCP stack handles the
// handshake and segmentation and no user-space TCP is needed.
type dnsTCPListener struct {
	ln     net.Listener
	server *RawServer
	closed chan struct{}
	once   sync.Once
}

// startTCPDNS binds the gateway address on TCP port 53 when the in-tunnel DNS
// service is enabled. A failure (port in use, no permission) is logged and
// TCP DNS packets to the gateway keep being dropped as before.
func (s *RawServer) startTCPDNS() {
	if s.gatewayDNS == "" {
		return
	}
	addr := net.JoinHostPort(s.gatewayDNS, "53")
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Printf("upn: tcp dns listener on %s unavailable (%v); truncated DNS replies will time out", addr, err)
		return
	}
	l := &dnsTCPListener{ln: ln, server: s, closed: make(chan struct{})}
	s.tcpDNS.Store(l)
	go l.serve()
}

func (l *dnsTCPListener) close() {
	l.once.Do(func() {
		close(l.closed)
		_ = l.ln.Close()
	})
}

func (l *dnsTCPListener) serve() {
	for {
		conn, err := l.ln.Accept()
		if err != nil {
			select {
			case <-l.closed:
				return
			default:
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			log.Printf("upn: tcp dns listener stopped: %v", err)
			return
		}
		go l.handle(conn)
	}
}

// handle serves one TCP DNS connection: length-prefixed queries (RFC 1035
// 4.2.2) are answered in order until the client closes or the deadline
// passes.
func (l *dnsTCPListener) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	for {
		var lb [2]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(lb[:]))
		if n < 12 || n > 4096 {
			return
		}
		query := make([]byte, n)
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		if !validDNSQuery(query) {
			return
		}
		if l.server.dnsSem == nil {
			return
		}
		select {
		case l.server.dnsSem <- struct{}{}:
		default:
			return
		}
		reply, err := l.server.exchangeDNS(query)
		<-l.server.dnsSem
		if err != nil || len(reply) < 12 || len(reply) > 65535 {
			return
		}
		out := make([]byte, 2+len(reply))
		binary.BigEndian.PutUint16(out[:2], uint16(len(reply)))
		copy(out[2:], reply)
		if _, err := conn.Write(out); err != nil {
			return
		}
	}
}
