// Package splittunnel implements split-tunneling policy for the UPN client:
// tunnel everything, tunnel only selected applications, or smart mode which
// bypasses .ir domains, Iranian IP ranges and Iranian applications.
package splittunnel

import (
	"net/netip"
	"path"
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

// normalizeAppName reduces a process name or path to its lowercase base name
// without an .exe suffix. Both / and \ path separators are recognised because
// the proxy may see Windows paths while running on another platform in tests.
func normalizeAppName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.ReplaceAll(n, "\\", "/")
	n = path.Base(n)
	if n == "." || n == "/" {
		return ""
	}
	return strings.TrimSuffix(n, ".exe")
}

// appTokens splits a process name into lowercase alphanumeric words so a
// keyword only matches a whole word: "shad" matches "shad.exe" but not
// "shadowsocks.exe", and "blu" matches "blubank" but not "bluetooth".
func appTokens(name string) []string {
	base := normalizeAppName(name)
	if base == "" {
		return nil
	}
	return strings.FieldsFunc(base, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
}

// NormalizeSelected trims, lowercases and de-duplicates app names.
func NormalizeSelected(list []string) []string {
	seen := make(map[string]struct{}, len(list))
	out := make([]string, 0, len(list))
	for _, item := range list {
		name := normalizeAppName(item)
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
// Matching is on whole name tokens only, so unrelated apps whose names merely
// contain a keyword (shadowsocks for "shad", bluetooth for "blu") are not
// misclassified.
func IsIranianApp(name string) bool {
	tokens := appTokens(name)
	if len(tokens) == 0 {
		return false
	}
	for _, token := range tokens {
		for _, keyword := range iranianAppKeywords {
			if token == keyword {
				return true
			}
		}
	}
	return false
}

// AppSelected reports whether the given process/app exactly matches an entry
// of the selected list (base name, case-insensitive, optional .exe suffix).
func AppSelected(app string, selected []string) bool {
	normApp := normalizeAppName(app)
	if normApp == "" {
		return false
	}
	for _, item := range selected {
		want := normalizeAppName(item)
		if want == "" {
			continue
		}
		if want == normApp {
			return true
		}
	}
	return false
}
