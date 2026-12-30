package main

import (
	"net/netip"
	"testing"
)

func TestPublicEndpointAddr(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"203.0.113.7", "203.0.113.7", true},
		{"203.0.113.7:3478", "203.0.113.7", true},
		{"udp://203.0.113.7", "203.0.113.7", true},
		{"udp://203.0.113.7:3478/", "203.0.113.7", true},
		{"[2001:db8::1]:3478", "2001:db8::1", true},
		{"2001:db8::1", "2001:db8::1", true},
		{"::ffff:203.0.113.7", "203.0.113.7", true},
		{"vpn.example.com", "", false},
		{"vpn.example.com:3478", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, ok := publicEndpointAddr(tc.in)
		if ok != tc.ok {
			t.Errorf("publicEndpointAddr(%q) ok = %v, want %v", tc.in, ok, tc.ok)
			continue
		}
		if ok && got != netip.MustParseAddr(tc.want) {
			t.Errorf("publicEndpointAddr(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

// M3: the deny list always contains the public endpoint and the host's own
// interface addresses (loopback at least).
func TestLocalEgressDeniedAddrs(t *testing.T) {
	addrs := localEgressDeniedAddrs("203.0.113.7")
	var hasPublic, hasLoopback bool
	for _, a := range addrs {
		if a == netip.MustParseAddr("203.0.113.7") {
			hasPublic = true
		}
		if a == netip.MustParseAddr("127.0.0.1") {
			hasLoopback = true
		}
	}
	if !hasPublic {
		t.Fatalf("deny list %v does not contain the public endpoint", addrs)
	}
	if !hasLoopback {
		t.Fatalf("deny list %v does not contain 127.0.0.1", addrs)
	}
	if got := localEgressDeniedAddrs("vpn.example.com"); len(got) == 0 {
		t.Fatal("hostname endpoint produced an empty deny list (interface addresses missing)")
	}
}
