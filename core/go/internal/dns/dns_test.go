package dns

import (
	"errors"
	"testing"
)

func TestValidateRejectsInvalidAndUnusableResolvers(t *testing.T) {
	cases := []Config{
		{Mode: "bogus"},
		{Mode: "custom"},
		{Mode: "custom", PrimaryV4: "dns.example.com"},
		{Mode: "custom", PrimaryV4: "1.1.1"},
		{Mode: "custom", PrimaryV4: "1.1.1.1", SecondaryV4: "1.1.1.1"},
		{Mode: "custom", PrimaryV4: "0.0.0.0"},
		{Mode: "custom", PrimaryV4: "127.0.0.1"},
		{Mode: "custom", PrimaryV4: "169.254.169.254"},
		{Mode: "custom", PrimaryV4: "224.0.0.1"},
		{Mode: "custom", PrimaryV4: "1.1.1.1", PrimaryV6: "2606:4700:4700::1111", SecondaryV6: "2606:4700:4700::1111"},
		{Mode: "custom", PrimaryV4: "1.1.1.1", PrimaryV6: "::1"},
		{Mode: "custom", PrimaryV4: "1.1.1.1", PrimaryV6: "fe80::1"},
		{Mode: "custom", PrimaryV4: "1.1.1.1", PrimaryV6: "ff02::1"},
	}
	for _, cfg := range cases {
		if err := Validate(cfg); !errors.Is(err, ErrInvalidDNSAddress) {
			t.Errorf("Validate(%+v) = %v, want ErrInvalidDNSAddress", cfg, err)
		}
	}
}

func TestValidateAcceptsValidConfigurations(t *testing.T) {
	valid := []Config{
		{Mode: "auto"},
		{Mode: "custom", PrimaryV4: "1.1.1.1"},
		{Mode: "custom", PrimaryV4: "1.1.1.1", SecondaryV4: "1.0.0.1"},
		{Mode: "custom", PrimaryV4: "1.1.1.1", PrimaryV6: "2606:4700:4700::1111", SecondaryV6: "2606:4700:4700::1001"},
		{Mode: "custom", PrimaryV4: "10.0.0.53"},
	}
	for _, cfg := range valid {
		if err := Validate(cfg); err != nil {
			t.Errorf("Validate(%+v) = %v, want nil", cfg, err)
		}
	}
}

func TestPrecedenceCustomAppOverServerAndRestoreOnDisconnect(t *testing.T) {
	m := NewManager()
	serverDefaults := Config{Mode: "custom", PrimaryV4: "9.9.9.9"}

	// Application is automatic: server-provided DNS applies for the session.
	m.ApplyForSession(serverDefaults)
	if got := m.Get().Effective.PrimaryV4; got != "9.9.9.9" {
		t.Fatalf("effective primary = %q, want server default 9.9.9.9", got)
	}

	// Application custom DNS takes precedence over server-provided DNS.
	custom := Config{Mode: "custom", PrimaryV4: "1.1.1.1"}
	if err := m.Set(custom, false); err != nil {
		t.Fatalf("Set: %v", err)
	}
	m.ApplyForSession(serverDefaults)
	if got := m.Get().Effective.PrimaryV4; got != "1.1.1.1" {
		t.Fatalf("effective primary = %q, want application custom 1.1.1.1", got)
	}

	// Restoring on disconnect clears the session override and returns to the
	// application default (Quad9 9.9.9.9), not to the application custom DNS
	// that was set while connected.
	m.RestoreOnDisconnect()
	if got := m.Get().Effective.PrimaryV4; got != DefaultPrimaryV4 {
		t.Fatalf("after disconnect effective primary = %q, want default %s", got, DefaultPrimaryV4)
	}
}

func TestSetWhileConnectedKeepsPreviousForRollback(t *testing.T) {
	m := NewManager()
	m.ApplyForSession(Config{Mode: "custom", PrimaryV4: "9.9.9.9"})

	live := Config{Mode: "custom", PrimaryV4: "1.1.1.1"}
	if err := m.Set(live, true); err != nil {
		t.Fatalf("Set live: %v", err)
	}
	if got := m.Get().Effective.PrimaryV4; got != "1.1.1.1" {
		t.Fatalf("live change not effective: %q", got)
	}
	// A rejected config must not alter effective DNS.
	if err := m.Set(Config{Mode: "custom", PrimaryV4: "127.0.0.1"}, true); err == nil {
		t.Fatal("loopback DNS should be rejected")
	}
	if got := m.Get().Effective.PrimaryV4; got != "1.1.1.1" {
		t.Fatalf("rejected config changed effective DNS to %q", got)
	}
	m.RestoreOnDisconnect()
	if got := m.Get().Effective.PrimaryV4; got != DefaultPrimaryV4 {
		t.Fatalf("disconnect did not restore pre-session DNS: %q, want %s", got, DefaultPrimaryV4)
	}
}
