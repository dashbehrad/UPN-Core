//go:build linux

package servervpn

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/netpolicy"
)

// icmpEchoFrame builds an IPv4 packet from src to dst carrying an ICMP
// message with the given type and code, with correct IPv4 and ICMP checksums.
func icmpEchoFrame(src, dst [4]byte, icmpType, code byte, payload []byte) []byte {
	icmp := make([]byte, 8+len(payload))
	icmp[0] = icmpType
	icmp[1] = code
	binary.BigEndian.PutUint16(icmp[4:6], 0x4242)
	binary.BigEndian.PutUint16(icmp[6:8], 1)
	copy(icmp[8:], payload)
	binary.BigEndian.PutUint16(icmp[2:4], icmpChecksum(icmp))
	pkt := make([]byte, 20+len(icmp))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 1 // ICMP
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipv4HeaderChecksum(pkt[:20]))
	copy(pkt[20:], icmp)
	return pkt
}

// icmpChecksum is the one's-complement checksum over an ICMP message.
func icmpChecksum(msg []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(msg); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(msg[i : i+2]))
	}
	if len(msg)%2 == 1 {
		sum += uint32(msg[len(msg)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// tcpFrame builds an IPv4/TCP packet with the given ports and flags.
func tcpFrame(src, dst [4]byte, srcPort, dstPort uint16, flags byte) []byte {
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], 1)
	tcp[12] = 5 << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	pkt := make([]byte, 20+len(tcp))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 6
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipv4HeaderChecksum(pkt[:20]))
	copy(pkt[20:], tcp)
	return pkt
}

// strictWizardPolicy is the egress policy of a server installed by the setup
// wizard: its server.json has no allow_private_targets key, so
// AllowPrivateTargets is false and only public destinations are permitted
// (plus the server's own public endpoint on the deny list, as upnd builds it).
func strictWizardPolicy(t *testing.T) netpolicy.Policy {
	t.Helper()
	p, err := netpolicy.New(false, nil)
	if err != nil {
		t.Fatalf("netpolicy.New: %v", err)
	}
	if p.AllowsAddr(netip.MustParseAddr("10.88.0.1")) {
		t.Fatal("test setup: strict policy unexpectedly allows the tunnel gateway")
	}
	return p.WithDeniedAddrs([]netip.Addr{netip.MustParseAddr("185.19.33.21")})
}

// TestInTunnelProbeEchoToGatewayPassesStrictPolicy reproduces the Android
// "no in-tunnel probe answer" failure: the data-plane probe is an ICMP echo
// request from the client's lease to the tunnel gateway, and with a
// wizard-installed server (allow_private_targets unset, so the strict policy
// denies 10.0.0.0/8) the gateway echo was dropped by the egress policy before
// it reached the TUN device, so the kernel never answered it.
func TestInTunnelProbeEchoToGatewayPassesStrictPolicy(t *testing.T) {
	srv, ft, c, clientIP := newDNSTestServer(t, []string{"127.0.0.1:1"})
	srv.policy = strictWizardPolicy(t)
	gateway := [4]byte{10, 88, 0, 1}
	pkt := icmpEchoFrame(clientIP, gateway, 8, 0, []byte("upn-webrtc-probe"))
	if err := srv.handleClientPacket(c, clientIP, pkt); err != nil {
		t.Fatalf("handleClientPacket: %v", err)
	}
	select {
	case got := <-ft.written:
		if len(got) != len(pkt) {
			t.Fatalf("written packet %d bytes, want %d", len(got), len(pkt))
		}
		if got[20] != 8 || got[21] != 0 {
			t.Fatalf("written ICMP type/code = %d/%d, want 8/0", got[20], got[21])
		}
		if got[16] != 10 || got[17] != 88 || got[18] != 0 || got[19] != 1 {
			t.Fatalf("written packet destination = %v, want the gateway", got[16:20])
		}
	case <-time.After(time.Second):
		t.Fatalf("gateway ICMP echo request was dropped (rxPolicyDeny=%d); the in-tunnel probe cannot be answered",
			srv.stats.rxPolicyDeny.Load())
	}
	if n := srv.stats.rxPolicyDeny.Load(); n != 0 {
		t.Fatalf("rxPolicyDeny = %d, want 0", n)
	}
}

// TestStrictPolicyStillGuardsEveryOtherDestination: only ICMP echo requests
// (type 8, code 0) addressed to the gateway bypass the egress policy. Other
// ICMP types to the gateway, private hosts beyond the gateway, and non-DNS
// traffic to the gateway stay under the policy; public destinations and the
// gateway's UDP/TCP DNS remain reachable.
func TestStrictPolicyStillGuardsEveryOtherDestination(t *testing.T) {
	gateway := [4]byte{10, 88, 0, 1}
	cases := []struct {
		name    string
		build   func(clientIP [4]byte) []byte
		allowed bool
	}{
		{"gateway echo request", func(ip [4]byte) []byte { return icmpEchoFrame(ip, gateway, 8, 0, []byte("probe")) }, true},
		{"gateway echo reply", func(ip [4]byte) []byte { return icmpEchoFrame(ip, gateway, 0, 0, []byte("probe")) }, false},
		{"gateway destination unreachable", func(ip [4]byte) []byte { return icmpEchoFrame(ip, gateway, 3, 3, nil) }, false},
		{"gateway timestamp request", func(ip [4]byte) []byte { return icmpEchoFrame(ip, gateway, 13, 0, nil) }, false},
		{"gateway echo request with bad code", func(ip [4]byte) []byte { return icmpEchoFrame(ip, gateway, 8, 1, []byte("probe")) }, false},
		{"private host beyond gateway", func(ip [4]byte) []byte { return icmpEchoFrame(ip, [4]byte{10, 88, 0, 5}, 8, 0, []byte("probe")) }, false},
		{"host LAN echo request", func(ip [4]byte) []byte { return icmpEchoFrame(ip, [4]byte{192, 168, 1, 1}, 8, 0, []byte("probe")) }, false},
		{"public echo request", func(ip [4]byte) []byte { return icmpEchoFrame(ip, [4]byte{1, 1, 1, 1}, 8, 0, []byte("probe")) }, true},
		{"gateway TCP 443", func(ip [4]byte) []byte { return tcpFrame(ip, gateway, 40000, 443, 0x02) }, false},
		{"gateway UDP 123", func(ip [4]byte) []byte { return buildUDPIPv4Packet(ip, gateway, 40000, 123, []byte("x")) }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, ft, c, clientIP := newDNSTestServer(t, []string{"127.0.0.1:1"})
			srv.policy = strictWizardPolicy(t)
			pkt := tc.build(clientIP)
			if err := srv.handleClientPacket(c, clientIP, pkt); err != nil {
				t.Fatalf("handleClientPacket: %v", err)
			}
			if tc.allowed {
				select {
				case <-ft.written:
				case <-time.After(time.Second):
					t.Fatalf("packet was dropped, want it written to the TUN device")
				}
				return
			}
			select {
			case got := <-ft.written:
				t.Fatalf("packet of %d bytes was written to the TUN device, want it denied", len(got))
			case <-time.After(100 * time.Millisecond):
			}
		})
	}
}

// The echo bypass must not weaken source validation: an echo request to the
// gateway from an address other than the client's lease is still rejected.
func TestGatewayEchoStillChecksSourceAddress(t *testing.T) {
	srv, ft, c, clientIP := newDNSTestServer(t, []string{"127.0.0.1:1"})
	srv.policy = strictWizardPolicy(t)
	spoofed := icmpEchoFrame([4]byte{10, 88, 0, 9}, [4]byte{10, 88, 0, 1}, 8, 0, []byte("probe"))
	if err := srv.handleClientPacket(c, clientIP, spoofed); err != nil {
		t.Fatalf("handleClientPacket: %v", err)
	}
	select {
	case got := <-ft.written:
		t.Fatalf("spoofed-source echo (%d bytes) was written to the TUN device", len(got))
	case <-time.After(100 * time.Millisecond):
	}
	if n := srv.stats.rxSrcMismatch.Load(); n != 1 {
		t.Fatalf("rxSrcMismatch = %d, want 1", n)
	}
}

// The in-tunnel probe also needs the host firewall to let the echo reach the
// kernel on the tunnel interface, so upnd installs an INPUT accept rule scoped
// to the tunnel interface, the gateway address and ICMP echo-request, next to
// the existing TCP DNS input rule (and in its own nft table so the two do not
// flush each other).
func TestGatewayICMPInputRuleArgs(t *testing.T) {
	check := icmpInputIptablesArgs("-C", "upn-srv0", "10.88.0.1")
	wantCheck := []string{"-t", "filter", "-C", "INPUT", "-i", "upn-srv0", "-d", "10.88.0.1/32", "-p", "icmp", "--icmp-type", "echo-request", "-j", "ACCEPT"}
	if strings.Join(check, " ") != strings.Join(wantCheck, " ") {
		t.Fatalf("check args = %v, want %v", check, wantCheck)
	}
	ins := icmpInputIptablesArgs("-I", "upn-srv0", "10.88.0.1")
	wantIns := []string{"-t", "filter", "-I", "INPUT", "1", "-i", "upn-srv0", "-d", "10.88.0.1/32", "-p", "icmp", "--icmp-type", "echo-request", "-j", "ACCEPT"}
	if strings.Join(ins, " ") != strings.Join(wantIns, " ") {
		t.Fatalf("insert args = %v, want %v", ins, wantIns)
	}
	rules := nftICMPInputRules("upn-srv0", "10.88.0.1")
	var lines []string
	for _, r := range rules {
		lines = append(lines, strings.Join(r, " "))
	}
	all := strings.Join(lines, "\n")
	for _, want := range []string{
		"add table ip upn_icmp",
		"add chain ip upn_icmp input { type filter hook input priority filter ; }",
		"flush chain ip upn_icmp input",
		`add rule ip upn_icmp input iifname "upn-srv0" ip daddr 10.88.0.1 icmp type echo-request accept`,
	} {
		if !strings.Contains(all, want) {
			t.Fatalf("nft ICMP input rules missing %q:\n%s", want, all)
		}
	}
	// The DNS input rules keep their own table and chain.
	dnsRules := nftDNSInputRules("upn-srv0", "10.88.0.1")
	if strings.Join(dnsRules[0], " ") != "add table ip upn_dns" {
		t.Fatalf("DNS input rules no longer target table ip upn_dns: %v", dnsRules[0])
	}
}
