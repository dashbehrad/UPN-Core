package splittunnel

import (
	"net/netip"
	"testing"
)

func TestIranMatches(t *testing.T) {
	if IranPrefixCount() < 100 {
		t.Fatalf("expected embedded Iranian prefixes, got %d", IranPrefixCount())
	}
	if !IsIranHost("example.ir") || !IsIranHost("sub.EXAMPLE.IR.") || IsIranHost("example.com") {
		t.Fatal(".ir host matching failed")
	}
	if !IsIranIP(netip.MustParseAddr("2.144.1.1")) {
		t.Fatal("2.144.1.1 should be an Iranian IP")
	}
	if IsIranIP(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("8.8.8.8 must not be Iranian")
	}
	if !IsIranianApp("Divar.exe") || !IsIranianApp("ir.divar") || IsIranianApp("chrome.exe") {
		t.Fatal("Iranian app matching failed")
	}
}

func TestSelectedAppsAndModes(t *testing.T) {
	selected := NormalizeSelected([]string{" Chrome.exe ", "chrome", "", "Firefox.exe"})
	if len(selected) != 2 {
		t.Fatalf("normalize selected = %v", selected)
	}
	if !AppSelected("chrome.exe", selected) || !AppSelected("firefox", selected) || AppSelected("code.exe", selected) {
		t.Fatal("selected app matching failed")
	}
	if NormalizeMode("SMART") != ModeSmart || NormalizeMode("bogus") != ModeAll {
		t.Fatal("mode normalization failed")
	}
}
