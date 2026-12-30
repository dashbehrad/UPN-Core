package netpolicy

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestStrictPolicyBlocksSpecialDestinations(t *testing.T) {
	p := StrictPolicy()
	blocked := []string{
		"127.0.0.1", "10.0.0.5", "172.16.4.2", "192.168.1.10", "169.254.169.254",
		"100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "fc00::1",
		"fe80::1", "::ffff:127.0.0.1",
	}
	for _, raw := range blocked {
		addr := parse(t, raw)
		if p.AllowsAddr(addr) {
			t.Errorf("strict policy allowed %s", raw)
		}
	}
	for _, raw := range []string{"1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"} {
		if !p.AllowsAddr(parse(t, raw)) {
			t.Errorf("strict policy blocked public destination %s", raw)
		}
	}
}

func TestAllowlistAndPrivateOverride(t *testing.T) {
	p, err := New(false, []string{"192.168.1.0/24", "fd00::/8"})
	if err != nil {
		t.Fatal(err)
	}
	if !p.AllowsAddr(parse(t, "192.168.1.20")) || !p.AllowsAddr(parse(t, "fd00::5")) {
		t.Fatal("explicit allowlist entries were not permitted")
	}
	if p.AllowsAddr(parse(t, "192.168.2.20")) {
		t.Fatal("address outside allowlist was permitted")
	}

	open, err := New(true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !open.AllowsAddr(parse(t, "10.1.2.3")) {
		t.Fatal("allowPrivate policy should permit private destinations")
	}

	if _, err := New(false, []string{"not-a-cidr"}); err == nil {
		t.Fatal("invalid CIDR must be rejected")
	}
}

func TestResolveAllowedRejectsLoopbackHostname(t *testing.T) {
	p := StrictPolicy()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for _, host := range []string{"127.0.0.1", "localhost", "", "169.254.169.254"} {
		if _, err := p.ResolveAllowed(ctx, host); !errors.Is(err, ErrDestinationDenied) {
			t.Errorf("ResolveAllowed(%q) error = %v, want ErrDestinationDenied", host, err)
		}
	}
}

func TestAllowsIPv4Packet(t *testing.T) {
	p := StrictPolicy()
	public := make([]byte, 20)
	public[0] = 0x45
	copy(public[16:20], []byte{1, 1, 1, 1})
	if !p.AllowsIPv4Packet(public) {
		t.Fatal("public destination packet should be allowed")
	}
	internal := make([]byte, 20)
	internal[0] = 0x45
	copy(internal[16:20], []byte{10, 0, 0, 1})
	if p.AllowsIPv4Packet(internal) {
		t.Fatal("private destination packet must be dropped")
	}
	if p.AllowsIPv4Packet([]byte{0x60, 0, 0, 0}) {
		t.Fatal("short or non-IPv4 packet must be rejected")
	}
}

func BenchmarkStrictPolicyAllowsAddr(b *testing.B) {
	p := StrictPolicy()
	addr := netip.MustParseAddr("93.184.216.34")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if !p.AllowsAddr(addr) {
			b.Fatal("public address unexpectedly denied")
		}
	}
}

func parse(t *testing.T, raw string) netip.Addr {
	t.Helper()
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return addr
}

// M3: addresses in the deny list are refused even when they match the
// allowlist or private targets are allowed, and deny wins for mapped forms.
func TestDeniedAddrsWinOverAllowlist(t *testing.T) {
	p, err := New(true, []string{"10.0.0.0/8", "203.0.113.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	if !p.AllowsAddr(parse(t, "10.0.0.5")) {
		t.Fatal("allowPrivate policy should allow 10.0.0.5 before the deny list")
	}
	denied := []netip.Addr{parse(t, "10.0.0.5"), parse(t, "203.0.113.7"), netip.AddrFrom16(parse(t, "2001:db8::1").As16())}
	before := p
	p = p.WithDeniedAddrs(denied)
	for _, raw := range []string{"10.0.0.5", "203.0.113.7", "2001:db8::1", "::ffff:10.0.0.5"} {
		if p.AllowsAddr(parse(t, raw)) {
			t.Errorf("deny list did not block %s", raw)
		}
	}
	for _, raw := range []string{"10.0.0.6", "203.0.113.8"} {
		if !p.AllowsAddr(parse(t, raw)) {
			t.Errorf("deny list over-blocked %s", raw)
		}
	}
	if got := len(p.DeniedAddrs()); got != 3 {
		t.Fatalf("DeniedAddrs() = %d entries, want 3", got)
	}
	// The original policy is not modified by WithDeniedAddrs.
	if !before.AllowsAddr(parse(t, "10.0.0.5")) {
		t.Fatal("WithDeniedAddrs mutated the receiver")
	}
	// Invalid entries are ignored.
	p = p.WithDeniedAddrs([]netip.Addr{{}})
	if len(p.DeniedAddrs()) != 0 {
		t.Fatalf("invalid addr kept: %v", p.DeniedAddrs())
	}
}
