package main

import (
	"encoding/json"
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

// The setup wizard (apps/terminal/src/server_mgmt.rs ServerConfig) writes
// server.json without an allow_private_targets key, so the daemon's
// AllowPrivateTargets is false and the egress policy is strict: the tunnel
// gateway 10.88.0.1 is denied like any other private address. This is the
// configuration under which the client's in-tunnel ICMP probe to the gateway
// used to be dropped; servervpn.handleClientPacket now passes that one packet
// type to the TUN device ahead of the policy, while the policy itself stays
// strict for every other private destination.
func TestWizardServerConfigYieldsStrictPolicy(t *testing.T) {
	wizard := []byte(`{
		"display_name": "My UPN server",
		"public_endpoint": "185.19.33.21",
		"network_interface": "eth0",
		"role": "server",
		"webrtc_port": 3478,
		"webrtc_alt_ports": [8443, 2053],
		"webrtc_dtls_cert_path": "",
		"webrtc_dtls_key_path": "",
		"domain": "",
		"ipv4_subnet": "10.88.0.0/24",
		"ipv6_subnet": "",
		"dns_resolvers": ["1.1.1.1", "9.9.9.9"],
		"mtu": 1100,
		"max_peers": 50,
		"exit_node_enabled": false,
		"admin_identity": "",
		"server_peer_id": "peer-1"
	}`)
	var cfg serverFileConfig
	if err := json.Unmarshal(wizard, &cfg); err != nil {
		t.Fatalf("unmarshal wizard server.json: %v", err)
	}
	if cfg.AllowPrivateTargets {
		t.Fatal("wizard config must not enable allow_private_targets")
	}
	policy, err := serverEgressPolicy(cfg)
	if err != nil {
		t.Fatalf("serverEgressPolicy: %v", err)
	}
	for _, denied := range []string{"10.88.0.1", "10.88.0.5", "192.168.1.1", "127.0.0.1", "185.19.33.21"} {
		if policy.AllowsAddr(netip.MustParseAddr(denied)) {
			t.Errorf("strict wizard policy allows %s, want denied", denied)
		}
	}
	if !policy.AllowsAddr(netip.MustParseAddr("1.1.1.1")) {
		t.Error("strict wizard policy denies public address 1.1.1.1")
	}

	// With allow_private_targets enabled (the lab config) the gateway is
	// allowed by the policy; the probe must work under both configurations.
	cfg.AllowPrivateTargets = true
	policy, err = serverEgressPolicy(cfg)
	if err != nil {
		t.Fatalf("serverEgressPolicy (allow private): %v", err)
	}
	if !policy.AllowsAddr(netip.MustParseAddr("10.88.0.1")) {
		t.Error("allow_private_targets config denies the gateway")
	}
	if policy.AllowsAddr(netip.MustParseAddr("185.19.33.21")) {
		t.Error("allow_private_targets config allows the server's own public endpoint")
	}
}
