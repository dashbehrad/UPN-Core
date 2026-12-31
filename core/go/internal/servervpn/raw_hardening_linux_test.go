//go:build linux

package servervpn

import (
	"os"
	"path/filepath"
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

// When IPv6 is disabled for the whole system (ipv6.disable=1) the kernel has
// no per-interface IPv6 sysctl directory at all, which must count as "IPv6
// disabled", not as an error.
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

// At the default tunnel MTU of 1280 (the IPv6 minimum link MTU) the kernel does
// have IPv6 state for the interface, so disableIPv6 must write disable_ipv6=1
// rather than rely on the old "MTU below 1280 disables IPv6" behaviour.
func TestDisableIPv6WritesSysctlAtMTU1280(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "disable_ipv6")
	if err := os.WriteFile(path, []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	orig := ipv6ConfPath
	ipv6ConfPath = func(iface string) string {
		if iface != "upn-srv0" {
			t.Fatalf("ipv6ConfPath(%q), want upn-srv0", iface)
		}
		return dir
	}
	t.Cleanup(func() { ipv6ConfPath = orig })

	ok, note := disableIPv6("upn-srv0")
	if !ok {
		t.Fatalf("disableIPv6 = false (%s), want true", note)
	}
	if !strings.Contains(note, "disable_ipv6=1") || strings.Contains(note, "already set") {
		t.Fatalf("note = %q, want a fresh disable_ipv6=1 write", note)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(raw)) != "1" {
		t.Fatalf("disable_ipv6 = %q, want 1", strings.TrimSpace(string(raw)))
	}

	// A second call sees the value already written and reports it as such.
	ok, note = disableIPv6("upn-srv0")
	if !ok || !strings.Contains(note, "already set") {
		t.Fatalf("second disableIPv6 = %v (%s), want true/already set", ok, note)
	}
}

// The forward-chain MSS clamp is MTU-40: 1240 at the 1280 default, 1060 at the
// 1100 floor, and never below 536.
func TestMSSClampForMTU(t *testing.T) {
	for mtu, want := range map[int]int{1280: 1240, 1500: 1460, 1100: 1060, 1150: 1110, 576: 536, 500: 536} {
		if got := mssClampForMTU(mtu); got != want {
			t.Fatalf("mssClampForMTU(%d) = %d, want %d", mtu, got, want)
		}
	}
}

// At the default MTU of 1280 a full-size 1280-byte packet is accepted in both
// directions (client TUN -> server TUN and server TUN -> client), and only
// packets above 1280 are dropped as oversize.
func TestMTU1280FullSizePacketsAcceptedBothWays(t *testing.T) {
	allowAll, err := netpolicy.New(true, nil)
	if err != nil {
		t.Fatalf("netpolicy.New: %v", err)
	}
	srv, ft := newTestRawServer(t, allowAll)
	if srv.cfg.MTU != 1280 {
		t.Fatalf("test server MTU = %d, want 1280", srv.cfg.MTU)
	}
	ip, err := srv.Reserve()
	if err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	delivered := make(chan []byte, 4)
	detach := srv.AttachClientKeepLease(ip, func(p []byte) { delivered <- append([]byte(nil), p...) })
	defer detach()

	// TUN -> client: exactly 1280 bytes is delivered, 1281 is dropped.
	out := ipv4Packet([4]byte{1, 1, 1, 1}, ip)
	out = append(out, make([]byte, 1280-len(out))...)
	ft.deliver <- out
	select {
	case got := <-delivered:
		if len(got) != 1280 {
			t.Fatalf("delivered %d bytes, want 1280", len(got))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("1280-byte packet was not delivered to the client")
	}
	if c := srv.Counters(); c.TxOversize != 0 || c.TxDelivered != 1 {
		t.Fatalf("counters after 1280-byte TUN packet: %+v", c)
	}

	// client -> TUN: exactly 1280 bytes is written, 1281 is rejected.
	in := ipv4Packet(ip, [4]byte{8, 8, 8, 8})
	in = append(in, make([]byte, 1280-len(in))...)
	srv.InjectClientPacket(ip, in)
	if c := srv.Counters(); c.RxOversize != 0 || c.TunWritten != 1 {
		t.Fatalf("counters after 1280-byte client packet: %+v", c)
	}
	over := ipv4Packet(ip, [4]byte{8, 8, 8, 8})
	over = append(over, make([]byte, 1281-len(over))...)
	srv.InjectClientPacket(ip, over)
	if c := srv.Counters(); c.RxOversize != 1 || c.TunWritten != 1 {
		t.Fatalf("counters after 1281-byte client packet: %+v", c)
	}
}
