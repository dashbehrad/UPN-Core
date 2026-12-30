package main

import (
	"net"
	"net/netip"
	"strings"

	"github.com/upn-network/upn/core/go/internal/netpolicy"
)

// localEgressDeniedAddrs returns the addresses that the server must never
// forward client traffic to: every address of its own interfaces plus the
// public endpoint from server.json when it is an IP literal (review M3).
func localEgressDeniedAddrs(publicEndpoint string) []netip.Addr {
	var out []netip.Addr
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			default:
				continue
			}
			if addr, ok := netip.AddrFromSlice(ip); ok {
				out = append(out, addr.Unmap())
			}
		}
	}
	if addr, ok := publicEndpointAddr(publicEndpoint); ok {
		out = append(out, addr)
	}
	return out
}

// publicEndpointAddr extracts an IP literal from a public_endpoint value such
// as "203.0.113.7", "203.0.113.7:3478", "udp://203.0.113.7" or
// "[2001:db8::1]:3478". A hostname returns false.
func publicEndpointAddr(publicEndpoint string) (netip.Addr, bool) {
	host := strings.TrimSpace(publicEndpoint)
	for _, prefix := range []string{"udp://", "wss://", "https://", "tcp://"} {
		host = strings.TrimPrefix(host, prefix)
	}
	host = strings.TrimSuffix(host, "/")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// serverEgressPolicy builds the egress policy for a server.json. A config
// written by the setup wizard has no allow_private_targets key, so
// AllowPrivateTargets is false and only public destinations are permitted:
// the tunnel gateway (10.88.0.1) and every other private address are denied.
// The in-tunnel ICMP probe to the gateway is therefore handled in
// servervpn.handleClientPacket before the policy check, like gateway DNS. An
// invalid allowed_target_cidrs entry falls back to the strict policy.
func serverEgressPolicy(cfg serverFileConfig) (netpolicy.Policy, error) {
	policy, err := netpolicy.New(cfg.AllowPrivateTargets, cfg.AllowedTargetCIDRs)
	if err != nil {
		policy = netpolicy.StrictPolicy()
	}
	return policy.WithDeniedAddrs(localEgressDeniedAddrs(cfg.PublicEndpoint)), err
}
