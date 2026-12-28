// Package splittunnel implements split-tunneling policy for the UPN client:
// tunnel everything, tunnel only selected applications, or smart mode which
// bypasses .ir domains, Iranian IP ranges and Iranian applications.
package splittunnel

import (
	"net/netip"
	"strings"
)

const (
	ModeAll      = "all"
	ModeSelected = "selected"
	ModeSmart    = "smart"
)

var iranPrefixes []netip.Prefix

func init() {
	for _, raw := range iranCIDRs {
		if prefix, err := netip.ParsePrefix(raw); err == nil {
			iranPrefixes = append(iranPrefixes, prefix)
		}
	}
}

// NormalizeMode maps arbitrary input to a supported split-tunnel mode.
func NormalizeMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case ModeSelected:
		return ModeSelected
	case ModeSmart:
		return ModeSmart
	default:
		return ModeAll
	}
}

// NormalizeSelected trims, lowercases and de-duplicates app names.
func NormalizeSelected(list []string) []string {
	seen := make(map[string]struct{}, len(list))
	out := make([]string, 0, len(list))
	for _, item := range list {
		name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(item)), ".exe")
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

// IsIranHost reports whether host is an .ir domain.
func IsIranHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == "ir" || strings.HasSuffix(h, ".ir")
}

// IsIranIP reports whether addr falls inside an Iranian IPv4 allocation.
func IsIranIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range iranPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// How many Iranian prefixes are embedded (used by diagnostics/tests).
func IranPrefixCount() int { return len(iranPrefixes) }

var iranianAppKeywords = []string{
	"divar", "bale", "eitaa", "rubika", "rubino", "soroush", "bazaar", "cafebazaar",
	"myket", "snapp", "tapsi", "sheypoor", "alibaba", "balad", "digikala", "torob",
	"aparat", "namava", "filimo", "okala", "zarinpal", "shaparak", "sep", "blubank",
	"blu", "igap", "anardoni", "sibapp", "sibche", "irancell", "myirancell", "rightel",
	"hamrahmci", "shad", "eitaayar", "gap", "baleplus",
}

// IsIranianApp matches a process/app name against known Iranian applications.
func IsIranianApp(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	for _, keyword := range iranianAppKeywords {
		if strings.Contains(n, keyword) {
			return true
		}
	}
	return false
}

// AppSelected reports whether the given process/app matches the selected list.
func AppSelected(app string, selected []string) bool {
	normApp := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(app), ".exe"))
	if normApp == "" {
		return false
	}
	for _, item := range selected {
		want := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(item), ".exe"))
		if want == "" {
			continue
		}
		if want == normApp || strings.Contains(normApp, want) {
			return true
		}
	}
	return false
}
