// Package netpolicy implements the UPN server egress destination policy.
// It keeps an authorized exit node from being turned into an open proxy into
// private networks, loopback services, or cloud metadata endpoints.
package netpolicy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

var ErrDestinationDenied = errors.New("destination not permitted by UPN egress policy")

// reservedPrefixes are special-use ranges that must never be reached through
// the exit node unless the server operator explicitly allowlists them.
var reservedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// Policy is an immutable egress allowlist evaluated for every forwarded
// connection and every client-supplied tunnel packet.
type Policy struct {
	allowPrivate bool
	allowed      []netip.Prefix
	// denied are addresses that are refused even when they match the
	// allowlist or allowPrivate is set: the server's own interface addresses
	// and public endpoint (review M3). Deny wins over allow.
	denied []netip.Addr
}

// WithDeniedAddrs returns a copy of p that refuses the given addresses
// regardless of the allowlist or allowPrivate. The server passes its own
// interface addresses here so a client cannot use the exit node to reach
// services listening on the server itself (SSH, the admin panel, the IPC
// socket).
func (p Policy) WithDeniedAddrs(addrs []netip.Addr) Policy {
	out := p
	out.denied = nil
	for _, a := range addrs {
		a = a.Unmap()
		if a.IsValid() {
			out.denied = append(out.denied, a)
		}
	}
	return out
}

// DeniedAddrs returns a copy of the policy's deny list.
func (p Policy) DeniedAddrs() []netip.Addr {
	return append([]netip.Addr(nil), p.denied...)
}

// New builds a policy. Invalid CIDR entries are rejected so a typo can never
// silently widen access.
func New(allowPrivate bool, allowedCIDRs []string) (Policy, error) {
	allowed := make([]netip.Prefix, 0, len(allowedCIDRs))
	for _, raw := range allowedCIDRs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return Policy{}, fmt.Errorf("invalid allowed_target_cidrs entry %q: %w", raw, err)
		}
		allowed = append(allowed, prefix.Masked())
	}
	return Policy{allowPrivate: allowPrivate, allowed: allowed}, nil
}

// StrictPolicy is the default policy: public internet destinations only.
func StrictPolicy() Policy {
	return Policy{}
}

// AllowsAddr reports whether the policy permits reaching addr.
func (p Policy) AllowsAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	// Deny wins over every allow rule.
	for _, denied := range p.denied {
		if denied == addr {
			return false
		}
	}
	for _, prefix := range p.allowed {
		if prefix.Contains(addr) {
			return true
		}
	}
	if p.allowPrivate {
		return true
	}
	if !addr.IsGlobalUnicast() {
		return false
	}
	for _, prefix := range reservedPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

// ResolveAllowed resolves host (an IP literal or DNS name) and returns an
// address that the policy permits. Resolving here and dialing the returned
// address prevents DNS rebinding from bypassing the policy between check and
// connect.
func (p Policy) ResolveAllowed(ctx context.Context, host string) (netip.Addr, error) {
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if host == "" {
		return netip.Addr{}, fmt.Errorf("%w: empty host", ErrDestinationDenied)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !p.AllowsAddr(addr) {
			return netip.Addr{}, fmt.Errorf("%w: %s", ErrDestinationDenied, addr)
		}
		return addr.Unmap(), nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("resolve %q: %w", host, err)
	}
	for _, resolved := range addrs {
		addr, ok := netip.AddrFromSlice(resolved.IP)
		if ok && p.AllowsAddr(addr) {
			return addr.Unmap(), nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%w: %s", ErrDestinationDenied, host)
}

// AllowsIPv4Packet inspects the destination of a raw IPv4 packet supplied by
// an authenticated UPN2 client.
func (p Policy) AllowsIPv4Packet(pkt []byte) bool {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return false
	}
	var dst [4]byte
	copy(dst[:], pkt[16:20])
	return p.AllowsAddr(netip.AddrFrom4(dst))
}

// ResolveTimeout bounds DNS lookups performed for forwarded targets.
const ResolveTimeout = 4 * time.Second
