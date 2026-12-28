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

func TestIranianAppMatchingIsExactOnTokens(t *testing.T) {
	matches := []string{
		"Divar.exe", "divar", "ir.divar", "C:\\Users\\me\\AppData\\Local\\Bale\\bale.exe",
		"blubank.exe", "shad.exe", "com.eitaa.messenger", "com.myirancell.app",
	}
	for _, name := range matches {
		if !IsIranianApp(name) {
			t.Fatalf("%q should be classified as an Iranian app", name)
		}
	}
	// Substring collisions that used to be misclassified.
	nonMatches := []string{
		"shadowsocks.exe", "shadowsocks-windows.exe", "bluetooth.exe", "btstack.exe",
		"september.exe", "gapminder.exe", "chrome.exe", "code.exe", "notepad.exe", "",
		"my-bluesky-app.exe",
	}
	for _, name := range nonMatches {
		if IsIranianApp(name) {
			t.Fatalf("%q must not be classified as an Iranian app", name)
		}
	}
}

func TestAppSelectedUsesBaseNameExactMatch(t *testing.T) {
	selected := NormalizeSelected([]string{"C:\\Program Files\\Google\\Chrome\\Application\\Chrome.exe", "firefox.exe"})
	if len(selected) != 2 || selected[0] != "chrome" || selected[1] != "firefox" {
		t.Fatalf("selected = %v", selected)
	}
	if !AppSelected("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", selected) {
		t.Fatal("full path to selected app must match")
	}
	if AppSelected("chromedriver.exe", selected) {
		t.Fatal("a different executable sharing a prefix must not match")
	}
	if AppSelected("notchrome.exe", selected) {
		t.Fatal("a different executable sharing a suffix must not match")
	}
}
