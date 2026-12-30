package webrtc

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/upn-network/upn/core/go/internal/netpolicy"
)

// StreamDialer implements StreamOpener for s-N channels: it resolves the
// target through the server's egress policy (the same netpolicy.Policy the
// legacy UPN1/UPN2 transports use), dials it over TCP with the TUN MTU's MSS
// clamped on the socket, and returns the connection for the channel relay.
type StreamDialer struct {
	Policy      netpolicy.Policy
	MSS         int
	DialTimeout time.Duration
}

// NewStreamDialer builds a StreamDialer. mss <= 0 leaves the kernel's MSS
// untouched.
func NewStreamDialer(policy netpolicy.Policy, mss int) *StreamDialer {
	return &StreamDialer{Policy: policy, MSS: mss, DialTimeout: 10 * time.Second}
}

// OpenStream dials target ("host:port").
func (d *StreamDialer) OpenStream(ctx context.Context, target string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(target))
	if err != nil || host == "" {
		return nil, fmt.Errorf("%w: %q", ErrInvalidTarget, target)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("%w: port %q", ErrInvalidTarget, portStr)
	}
	var addr netip.Addr
	if ip, perr := netip.ParseAddr(host); perr == nil {
		addr = ip
		if !d.Policy.AllowsAddr(addr) {
			return nil, fmt.Errorf("%w: %s", ErrDestinationDenied, addr)
		}
	} else {
		addr, err = d.Policy.ResolveAllowed(ctx, host)
		if err != nil {
			if errors.Is(err, netpolicy.ErrDestinationDenied) {
				return nil, fmt.Errorf("%w: %v", ErrDestinationDenied, err)
			}
			return nil, fmt.Errorf("%w: resolve %s: %v", ErrDialFailed, host, err)
		}
	}
	if addr.Is4() == false {
		// The tunnel is IPv4-only; an AAAA-only name cannot be dialed.
		return nil, fmt.Errorf("%w: %s has no IPv4 address", ErrDialFailed, host)
	}
	timeout := d.DialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	nd := net.Dialer{Timeout: timeout, Control: clampControl(d.MSS)}
	conn, err := nd.DialContext(ctx, "tcp4", net.JoinHostPort(addr.String(), portStr))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDialFailed, err)
	}
	return conn, nil
}

// UpstreamResolver implements Resolver for the dns channel by querying the
// server's configured DNS upstreams directly (the same list the legacy
// transports hand to clients as their resolver). It does not go through
// RawServer's built-in DNS proxy, which is tied to RawServer internals.
type UpstreamResolver struct {
	Upstreams []string // "ip" or "ip:port"; a bare IP means :53
	Timeout   time.Duration
}

// NewUpstreamResolver normalises the upstream list.
func NewUpstreamResolver(upstreams []string) *UpstreamResolver {
	out := make([]string, 0, len(upstreams))
	for _, u := range upstreams {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(u); err != nil {
			u = net.JoinHostPort(strings.Trim(u, "[]"), "53")
		}
		out = append(out, u)
	}
	return &UpstreamResolver{Upstreams: out, Timeout: 4 * time.Second}
}

// Resolve sends one recursive query for name/qtype to the upstreams in order
// and returns the first reply. A non-zero RCode is returned in the reply, not
// as an error.
func (r *UpstreamResolver) Resolve(ctx context.Context, name string, qtype uint16) (DNSReply, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return DNSReply{}, errors.New("empty name")
	}
	if len(r.Upstreams) == 0 {
		return DNSReply{}, errors.New("no dns upstreams configured")
	}
	if qtype == 0 {
		qtype = uint16(dnsmessage.TypeA)
	}
	qname, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return DNSReply{}, fmt.Errorf("invalid name %q: %w", name, err)
	}
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	msg := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	msg.EnableCompression()
	if err := msg.StartQuestions(); err != nil {
		return DNSReply{}, err
	}
	if err := msg.Question(dnsmessage.Question{Name: qname, Type: dnsmessage.Type(qtype), Class: dnsmessage.ClassINET}); err != nil {
		return DNSReply{}, err
	}
	query, err := msg.Finish()
	if err != nil {
		return DNSReply{}, err
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	var lastErr error
	for _, up := range r.Upstreams {
		if ctx.Err() != nil {
			return DNSReply{}, ctx.Err()
		}
		resp, err := exchangeUDP(ctx, up, query, timeout)
		if err == nil && isTruncated(resp) {
			if tcpResp, terr := exchangeTCP(ctx, up, query, timeout); terr == nil {
				resp = tcpResp
			}
		}
		if err != nil {
			lastErr = err
			continue
		}
		reply, perr := parseDNSReply(resp)
		if perr != nil {
			lastErr = perr
			continue
		}
		return reply, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream answered")
	}
	return DNSReply{}, lastErr
}

func exchangeUDP(ctx context.Context, upstream string, query []byte, timeout time.Duration) ([]byte, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "udp", upstream)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	dl := time.Now().Add(timeout)
	if t, ok := ctx.Deadline(); ok && t.Before(dl) {
		dl = t
	}
	_ = conn.SetDeadline(dl)
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		// A datagram with another ID or question is stray or spoofed: keep
		// waiting for the real answer until the deadline (review L4).
		if !dnsResponseMatches(query, buf[:n]) {
			continue
		}
		reply := make([]byte, n)
		copy(reply, buf[:n])
		return reply, nil
	}
}

// dnsResponseMatches reports whether resp answers query: the same ID, QR set,
// the same opcode and the same question (name compared case-insensitively,
// type and class).
func dnsResponseMatches(query, resp []byte) bool {
	var qp, rp dnsmessage.Parser
	qh, err := qp.Start(query)
	if err != nil {
		return false
	}
	rh, err := rp.Start(resp)
	if err != nil {
		return false
	}
	if rh.ID != qh.ID || !rh.Response || rh.OpCode != qh.OpCode {
		return false
	}
	qq, err := qp.Question()
	if err != nil {
		return false
	}
	rq, err := rp.Question()
	if err != nil {
		return false
	}
	return rq.Type == qq.Type && rq.Class == qq.Class && strings.EqualFold(rq.Name.String(), qq.Name.String())
}

func exchangeTCP(ctx context.Context, upstream string, query []byte, timeout time.Duration) ([]byte, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", upstream)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	dl := time.Now().Add(timeout)
	if t, ok := ctx.Deadline(); ok && t.Before(dl) {
		dl = t
	}
	_ = conn.SetDeadline(dl)
	out := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(out[:2], uint16(len(query)))
	copy(out[2:], query)
	if _, err := conn.Write(out); err != nil {
		return nil, err
	}
	var lb [2]byte
	if _, err := readFull(conn, lb[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	buf := make([]byte, n)
	if _, err := readFull(conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func readFull(c net.Conn, b []byte) (int, error) {
	total := 0
	for total < len(b) {
		n, err := c.Read(b[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func isTruncated(resp []byte) bool {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil {
		return false
	}
	return h.Truncated
}

func parseDNSReply(resp []byte) (DNSReply, error) {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil {
		return DNSReply{}, err
	}
	reply := DNSReply{RCode: int(h.RCode)}
	// Consume the question section; AnswerHeader then walks the answers. A
	// reply with no answers (NXDOMAIN, SERVFAIL) is not an error: the RCode
	// says it all.
	if _, err := p.Question(); err != nil {
		return reply, nil
	}
	if err := p.SkipAllQuestions(); err != nil {
		return reply, nil
	}
	for {
		hdr, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return reply, err
		}
		rec := DNSRecord{
			Name: strings.TrimSuffix(hdr.Name.String(), "."),
			Type: uint16(hdr.Type),
			TTL:  hdr.TTL,
		}
		switch hdr.Type {
		case dnsmessage.TypeA:
			res, err := p.AResource()
			if err != nil {
				return reply, err
			}
			rec.Data = net.IP(res.A[:]).String()
		case dnsmessage.TypeAAAA:
			res, err := p.AAAAResource()
			if err != nil {
				return reply, err
			}
			rec.Data = net.IP(res.AAAA[:]).String()
		case dnsmessage.TypeCNAME:
			res, err := p.CNAMEResource()
			if err != nil {
				return reply, err
			}
			rec.Data = strings.TrimSuffix(res.CNAME.String(), ".")
		case dnsmessage.TypeNS:
			res, err := p.NSResource()
			if err != nil {
				return reply, err
			}
			rec.Data = strings.TrimSuffix(res.NS.String(), ".")
		case dnsmessage.TypePTR:
			res, err := p.PTRResource()
			if err != nil {
				return reply, err
			}
			rec.Data = strings.TrimSuffix(res.PTR.String(), ".")
		case dnsmessage.TypeMX:
			res, err := p.MXResource()
			if err != nil {
				return reply, err
			}
			rec.Data = fmt.Sprintf("%d %s", res.Pref, strings.TrimSuffix(res.MX.String(), "."))
		case dnsmessage.TypeSRV:
			res, err := p.SRVResource()
			if err != nil {
				return reply, err
			}
			rec.Data = fmt.Sprintf("%d %d %d %s", res.Priority, res.Weight, res.Port, strings.TrimSuffix(res.Target.String(), "."))
		case dnsmessage.TypeTXT:
			res, err := p.TXTResource()
			if err != nil {
				return reply, err
			}
			rec.Data = strings.Join(res.TXT, "")
		default:
			res, err := p.UnknownResource()
			if err != nil {
				return reply, err
			}
			rec.Data = hex.EncodeToString(res.Data)
		}
		reply.Answers = append(reply.Answers, rec)
	}
	return reply, nil
}
