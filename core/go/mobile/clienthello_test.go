package mobile

import (
	"testing"

	"github.com/upn-network/upn/core/go/internal/clienthello"
	"github.com/upn-network/upn/core/go/internal/config"
)

// The Android Config carries the user's ClientHello profile from Tunnel
// Defaults. Empty means "auto"; a profile is normalised; an unknown value is
// ignored and keeps "auto".
func TestConfigClientHelloProfileNormalisation(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", clienthello.Auto},
		{"auto", clienthello.Auto},
		{" random ", clienthello.Auto},
		{"Chromium", clienthello.Chrome},
		{"chrome", clienthello.Chrome},
		{"firefox", clienthello.Firefox},
		{"OFF", clienthello.Off},
		{"safari", clienthello.Auto},
	}
	for _, tc := range cases {
		got, err := clienthello.Normalize(tc.in)
		if err != nil {
			// The session logs and keeps auto for an invalid value.
			got = clienthello.Auto
		}
		if got != tc.want {
			t.Errorf("Normalize(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Each valid profile connects end to end through the mobile session (the
// mimicry hook is installed in Connect and the DTLS handshake completes).
func TestConnectWithClientHelloProfiles(t *testing.T) {
	for _, profile := range []string{clienthello.Auto, clienthello.Chrome, clienthello.Firefox, clienthello.Off, "safari"} {
		t.Run(profile, func(t *testing.T) {
			l := startListener(t, "alice", testToken)
			pj := endpointProfileJSON(t, []config.WebRTCEndpoint{listenerEndpointOf(l)})
			cfg := memoryConfig(t, t.TempDir()+"/endpoint-memory.json")
			cfg.ClientHelloProfile = profile
			s, err := Connect(pj, cfg)
			if err != nil {
				t.Fatalf("Connect with ClientHello profile %q: %v", profile, err)
			}
			defer s.Close()
			if !s.transport.Dial.DTLSMimicry && profile != clienthello.Off {
				t.Fatalf("profile %q: DTLSMimicry = false, want true", profile)
			}
			if profile == clienthello.Off && s.transport.Dial.DTLSMimicry {
				t.Fatal("profile off: DTLSMimicry = true, want false")
			}
			if profile == "safari" && s.transport.ClientHelloProfile != clienthello.Auto {
				t.Fatalf("invalid profile fell back to %q, want auto", s.transport.ClientHelloProfile)
			}
		})
	}
}
