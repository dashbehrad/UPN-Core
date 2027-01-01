package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/upn-network/upn/core/go/internal/smarttun"
)

func intPtr(v int) *int { return &v }

func TestResolveHandshakeMTU(t *testing.T) {
	// Unset: pion's default 1200, silently, so old configs are unaffected.
	if got, note := resolveHandshakeMTU(serverFileConfig{}); got != 1200 || note != "" {
		t.Fatalf("unset handshake_mtu = %d, %q; want 1200, no note", got, note)
	}
	// The installer's Smart TUN value is used as configured.
	if got, note := resolveHandshakeMTU(serverFileConfig{HandshakeMTU: intPtr(64)}); got != 64 || note != "" {
		t.Fatalf("handshake_mtu 64 = %d, %q; want 64, no note", got, note)
	}
	// The bounds are inclusive.
	for _, v := range []int{smarttun.MinHandshakeMTU, smarttun.MaxHandshakeMTU} {
		if got, note := resolveHandshakeMTU(serverFileConfig{HandshakeMTU: intPtr(v)}); got != v || note != "" {
			t.Fatalf("handshake_mtu %d = %d, %q; want %d, no note", v, got, note, v)
		}
	}
	// Out of range or zero: fall back to the default with a warning.
	for _, v := range []int{0, -1, smarttun.MinHandshakeMTU - 1, smarttun.MaxHandshakeMTU + 1, 65535} {
		got, note := resolveHandshakeMTU(serverFileConfig{HandshakeMTU: intPtr(v)})
		if got != defaultHandshakeMTU || !strings.Contains(note, "handshake_mtu") || !strings.Contains(note, "warning") {
			t.Fatalf("handshake_mtu %d = %d, %q; want fallback to %d with a warning", v, got, note, defaultHandshakeMTU)
		}
	}
}

func TestServerFileConfigParsesHandshakeMTU(t *testing.T) {
	// An old server.json without the key leaves it unset.
	var old serverFileConfig
	if err := json.Unmarshal([]byte(`{"webrtc_port":443,"mtu":1280}`), &old); err != nil {
		t.Fatal(err)
	}
	if old.HandshakeMTU != nil {
		t.Fatalf("old config handshake_mtu = %d, want unset", *old.HandshakeMTU)
	}
	// The installer's config carries 64.
	var cur serverFileConfig
	if err := json.Unmarshal([]byte(`{"webrtc_port":443,"mtu":1280,"handshake_mtu":64}`), &cur); err != nil {
		t.Fatal(err)
	}
	if cur.HandshakeMTU == nil || *cur.HandshakeMTU != 64 {
		t.Fatalf("handshake_mtu = %v, want 64", cur.HandshakeMTU)
	}
	if got, note := resolveHandshakeMTU(cur); got != 64 || note != "" {
		t.Fatalf("resolved = %d, %q; want 64", got, note)
	}
}
