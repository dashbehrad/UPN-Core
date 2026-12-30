// Package clienthello defines the user-selectable DTLS ClientHello mimicry
// profile (the "ClientHello profile" setting in Android, the desktop app and
// the CLI).
//
// UPN's client can replace its first DTLS flight with a captured browser
// DTLS 1.2 ClientHello (see internal/dtlsmimic, adapted from
// Psiphon-Labs/covert-dtls). The profile chooses which browser family the
// hello pretends to be:
//
//	auto     pick a random captured Chrome or Firefox hello per session
//	chrome   pick a random captured Chrome hello per session
//	firefox  pick a random captured Firefox hello per session
//	off      send pion's plain DTLS ClientHello (no mimicry)
//
// Only Chrome and Firefox DTLS 1.2 fingerprints exist in the capture set;
// there is no iOS/Safari hello. The server side is unchanged: only the
// client's first flight is rewritten.
package clienthello

import (
	"fmt"
	"os"
	"strings"
)

// Profile names as stored in settings and sent over IPC.
const (
	Auto    = "auto"
	Chrome  = "chrome"
	Firefox = "firefox"
	Off     = "off"
)

// Env is the environment variable that sets the profile for a process that
// has no stored setting (the daemon and mobile read it at start-up).
// UPN_WEBRTC_DTLS_MIMICRY is still honoured as a legacy on/off switch.
const Env = "UPN_DTLS_CLIENTHELLO"

// LegacyMimicryEnv is the old on/off variable: "0", "off", "false" or "no"
// force Off; any other non-empty value selects Auto.
const LegacyMimicryEnv = "UPN_WEBRTC_DTLS_MIMICRY"

// Profiles lists the valid profile names in display order.
func Profiles() []string { return []string{Auto, Chrome, Firefox, Off} }

// Normalize validates and canonicalises a profile name. Empty, "random",
// "default" and "both" mean Auto; "chromium" means Chrome; "mozilla" means
// Firefox; "none", "plain" and "pion" mean Off. An unknown value is an error.
func Normalize(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", Auto, "random", "default", "both":
		return Auto, nil
	case Chrome, "chromium":
		return Chrome, nil
	case Firefox, "mozilla":
		return Firefox, nil
	case Off, "none", "plain", "pion", "disabled":
		return Off, nil
	}
	return "", fmt.Errorf("unknown ClientHello profile %q (valid: auto, chrome, firefox, off)", s)
}

// FromEnv returns the profile configured by the environment, or Auto when
// nothing is set. The legacy UPN_WEBRTC_DTLS_MIMICRY=0/off/false/no forces
// Off. An invalid value falls back to Auto.
func FromEnv() string {
	if v, ok := os.LookupEnv(LegacyMimicryEnv); ok {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "0", "off", "false", "no":
			return Off
		}
	}
	if v := strings.TrimSpace(os.Getenv(Env)); v != "" {
		if p, err := Normalize(v); err == nil {
			return p
		}
	}
	return Auto
}
