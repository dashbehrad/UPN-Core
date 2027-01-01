package desync

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// dnsQueryTimeout bounds one plain-DNS exchange with the configured resolver.
const dnsQueryTimeout = 4 * time.Second

// ResolveHost turns host into an IPv4 address. An IPv4 literal is returned
// as is; a hostname is resolved with a plain DNS A query sent to server (the
// IPv4 resolver of the Desync settings, port 53). It is used by the Test
// button: the test socket is not protected and does not follow the system
// resolver, so the name is resolved with the same DNS server the Desync TUN
// adapter hands to the OS.
func ResolveHost(ctx context.Context, server, host string) (netip.Addr, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return netip.Addr{}, errors.New("desync: resolve: empty host")
	}
	trimmed := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		if addr.Is4() {
			return addr, nil
		}
		return netip.Addr{}, fmt.Errorf("desync: resolve: %s is not an IPv4 address (Desync carries IPv4 only)", host)
	}
	if strings.ContainsAny(host, " \t\r\n/") || strings.Contains(host, ":") {
		return netip.Addr{}, fmt.Errorf("desync: resolve: invalid host %q", host)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, dnsQueryTimeout)
		defer cancel()
	}
	cfg := Config{DNS: server}.Normalize()
	if err := cfg.Validate(); err != nil {
		return netip.Addr{}, fmt.Errorf("desync: resolve: invalid DNS server %q: %w", server, err)
	}
	return queryA(ctx, net.JoinHostPort(cfg.DNS, "53"), host)
}

// queryA sends one recursive A query for host to the resolver at serverAddr
// (host:port) over UDP and returns the first IPv4 address in the answer
// section.
func queryA(ctx context.Context, serverAddr, host string) (netip.Addr, error) {
	server := serverAddr
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return netip.Addr{}, fmt.Errorf("desync: resolve: invalid name %q: %w", host, err)
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  name,
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	}
	if id, err := randomID(); err == nil {
		msg.Header.ID = id
	}
	query, err := msg.Pack()
	if err != nil {
		return netip.Addr{}, fmt.Errorf("desync: resolve: pack query: %w", err)
	}

	d := net.Dialer{}
	conn, err := d.DialContext(ctx, "udp", serverAddr)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("desync: resolve %s via %s: %w", host, server, err)
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write(query); err != nil {
		return netip.Addr{}, fmt.Errorf("desync: resolve %s via %s: %w", host, server, err)
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("desync: resolve %s via %s: %w", host, server, err)
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(buf[:n])
	if err != nil {
		return netip.Addr{}, fmt.Errorf("desync: resolve %s via %s: bad reply: %w", host, server, err)
	}
	if hdr.ID != msg.Header.ID {
		return netip.Addr{}, fmt.Errorf("desync: resolve %s via %s: reply id mismatch", host, server)
	}
	if hdr.RCode != dnsmessage.RCodeSuccess {
		return netip.Addr{}, fmt.Errorf("desync: resolve %s via %s: %s", host, server, hdr.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return netip.Addr{}, fmt.Errorf("desync: resolve %s via %s: bad reply: %w", host, server, err)
	}
	var cname string
	for {
		ah, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return netip.Addr{}, fmt.Errorf("desync: resolve %s via %s: bad reply: %w", host, server, err)
		}
		switch ah.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return netip.Addr{}, fmt.Errorf("desync: resolve %s via %s: bad reply: %w", host, server, err)
			}
			addr := netip.AddrFrom4(r.A)
			if addr.Is4() {
				return addr, nil
			}
		case dnsmessage.TypeCNAME:
			r, err := p.CNAMEResource()
			if err != nil {
				return netip.Addr{}, fmt.Errorf("desync: resolve %s via %s: bad reply: %w", host, server, err)
			}
			cname = r.CNAME.String()
		default:
			if err := p.SkipAnswer(); err != nil {
				return netip.Addr{}, fmt.Errorf("desync: resolve %s via %s: bad reply: %w", host, server, err)
			}
		}
	}
	if cname != "" {
		return netip.Addr{}, fmt.Errorf("desync: resolve %s via %s: no A record (CNAME %s)", host, server, cname)
	}
	return netip.Addr{}, fmt.Errorf("desync: resolve %s via %s: no A record", host, server)
}

func randomID() (uint16, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b[:]), nil
}
