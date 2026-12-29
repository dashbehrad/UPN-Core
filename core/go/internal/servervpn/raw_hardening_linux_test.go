//go:build linux

package servervpn

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/netpolicy"
)

func TestIPv6GuardRuleArgs(t *testing.T) {
	if got, want := ipv6GuardRuleArgs("-i", "upn-srv0"), []string{"-i", "upn-srv0", "-j", "DROP"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("inbound rule args = %v, want %v", got, want)
	}
	if got, want := ipv6GuardRuleArgs("-o", "upn-srv0"), []string{"-o", "upn-srv0", "-j", "DROP"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("outbound rule args = %v, want %v", got, want)
	}
}

// The iptables clamp must match only packets leaving through the tunnel
// interface: clamping the other direction to the tunnel MTU would raise the
// MSS the client advertised (1060) to the uplink's 1460.
func TestMSSClampIptablesArgs(t *testing.T) {
	check := mssClampIptablesArgs("-C", "upn-srv0")
	wantCheck := []string{"-t", "mangle", "-C", "FORWARD", "-o", "upn-srv0", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"}
	if !reflect.DeepEqual(check, wantCheck) {
		t.Fatalf("check args = %v, want %v", check, wantCheck)
	}
	ins := mssClampIptablesArgs("-I", "upn-srv0")
	wantIns := []string{"-t", "mangle", "-I", "FORWARD", "1", "-o", "upn-srv0", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"}
	if !reflect.DeepEqual(ins, wantIns) {
		t.Fatalf("insert args = %v, want %v", ins, wantIns)
	}
	if strings.Join(ins, " ") == strings.Join(check, " ") {
		t.Fatal("check and insert forms are identical")
	}
}

func TestNftMSSClampRules(t *testing.T) {
	rules := nftMSSClampRules("upn-srv0", 1060)
	var lines []string
	for _, r := range rules {
		lines = append(lines, strings.Join(r, " "))
	}
	all := strings.Join(lines, "\n")
	for _, want := range []string{
		"add table ip upn_mss",
		"add chain ip upn_mss forward { type filter hook forward priority mangle ; }",
		"flush chain ip upn_mss forward",
		`add rule ip upn_mss forward oifname "upn-srv0" tcp flags syn tcp option maxseg size set 1060`,
	} {
		if !strings.Contains(all, want) {
			t.Fatalf("nft MSS rules missing %q:\n%s", want, all)
		}
	}
}

func TestNftIPv6GuardRules(t *testing.T) {
	rules := nftIPv6GuardRules("upn-srv0")
	var lines []string
	for _, r := range rules {
		lines = append(lines, strings.Join(r, " "))
	}
	all := strings.Join(lines, "\n")
	for _, want := range []string{
		"add table ip6 upn_guard",
		`add rule ip6 upn_guard input iifname "upn-srv0" drop`,
		`add rule ip6 upn_guard forward iifname "upn-srv0" drop`,
		`add rule ip6 upn_guard forward oifname "upn-srv0" drop`,
		`add rule ip6 upn_guard output oifname "upn-srv0" drop`,
	} {
		if !strings.Contains(all, want) {
			t.Fatalf("nft IPv6 guard rules missing %q:\n%s", want, all)
		}
	}
}

// A tunnel interface whose MTU is below 1280 has no IPv6 sysctl directory at
// all (the kernel disabled IPv6 on it), which must count as "IPv6 disabled",
// not as an error.
func TestDisableIPv6MissingInterface(t *testing.T) {
	ok, note := disableIPv6("upn-nonexistent0")
	if !ok {
		t.Fatalf("disableIPv6 on a missing interface = false (%s), want true", note)
	}
	if !strings.Contains(note, "no IPv6 state") {
		t.Fatalf("note = %q", note)
	}
}

// Packets larger than the tunnel MTU are dropped and counted on both paths
// instead of being written to a TUN (or queued to a client) that cannot carry
// them.
func TestOversizePacketsDropped(t *testing.T) {
	allowAll, err := netpolicy.New(true, nil)
	if err != nil {
		t.Fatalf("netpolicy.New: %v", err)
	}
	srv, ft := newTestRawServer(t, allowAll)
	ip, err := srv.Reserve()
	if err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	delivered := make(chan []byte, 4)
	detach := srv.AttachClientKeepLease(ip, func(p []byte) { delivered <- append([]byte(nil), p...) })
	defer detach()

	// TUN -> client: one byte over the MTU.
	big := ipv4Packet([4]byte{1, 1, 1, 1}, ip)
	big = append(big, make([]byte, srv.cfg.MTU-len(big)+1)...)
	ft.deliver <- big
	// A normal packet right after proves the read loop kept going.
	okPkt := ipv4Packet([4]byte{1, 1, 1, 1}, ip)
	ft.deliver <- okPkt
	select {
	case got := <-delivered:
		if len(got) != len(okPkt) {
			t.Fatalf("delivered %d bytes, want the normal packet (%d)", len(got), len(okPkt))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("normal packet after the oversize one was not delivered")
	}
	if c := srv.Counters(); c.TxOversize != 1 || c.TxQueued != 1 || c.TxDelivered != 1 {
		t.Fatalf("counters after TUN oversize: %+v", c)
	}

	// client -> TUN: one byte over the MTU is rejected and counted.
	bigIn := ipv4Packet(ip, [4]byte{8, 8, 8, 8})
	bigIn = append(bigIn, make([]byte, srv.cfg.MTU-len(bigIn)+1)...)
	srv.InjectClientPacket(ip, bigIn)
	if c := srv.Counters(); c.RxOversize != 1 || c.TunWritten != 0 || c.RxPolicyDeny != 0 {
		t.Fatalf("counters after client oversize: %+v", c)
	}
	// And the MTU-sized packet is still accepted.
	okIn := ipv4Packet(ip, [4]byte{8, 8, 8, 8})
	okIn = append(okIn, make([]byte, srv.cfg.MTU-len(okIn))...)
	srv.InjectClientPacket(ip, okIn)
	if c := srv.Counters(); c.RxOversize != 1 || c.TunWritten != 1 {
		t.Fatalf("counters after MTU-sized client packet: %+v", c)
	}
}
