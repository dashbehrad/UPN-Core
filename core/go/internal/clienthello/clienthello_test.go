package clienthello

import (
	"reflect"
	"testing"
)

func TestNormalize(t *testing.T) {
	ok := map[string]string{
		"":           Auto,
		"  ":         Auto,
		"AUTO":       Auto,
		"random":     Auto,
		" default ":  Auto,
		"both":       Auto,
		"chrome":     Chrome,
		" Chromium ": Chrome,
		"firefox":    Firefox,
		"mozilla":    Firefox,
		"off":        Off,
		"none":       Off,
		"PLAIN":      Off,
		"pion":       Off,
		"disabled":   Off,
	}
	for in, want := range ok {
		got, err := Normalize(in)
		if err != nil || got != want {
			t.Errorf("Normalize(%q) = %q, %v; want %q, nil", in, got, err, want)
		}
	}
	for _, bad := range []string{"safari", "ios", "chrome,firefox", "1"} {
		if _, err := Normalize(bad); err == nil {
			t.Errorf("Normalize(%q) succeeded, want an error", bad)
		}
	}
}

func TestProfiles(t *testing.T) {
	want := []string{Auto, Chrome, Firefox, Off}
	if got := Profiles(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Profiles() = %v, want %v", got, want)
	}
}

func TestFromEnv(t *testing.T) {
	cases := []struct {
		name   string
		env    string
		legacy string
		want   string
	}{
		{"unset defaults to auto", "", "", Auto},
		{"env chrome", "chrome", "", Chrome},
		{"env firefox", "Firefox", "", Firefox},
		{"env off", "off", "", Off},
		{"env invalid falls back to auto", "safari", "", Auto},
		{"legacy 0 turns mimicry off", "chrome", "0", Off},
		{"legacy false turns mimicry off", "", "false", Off},
		{"legacy 1 keeps env profile", "firefox", "1", Firefox},
		{"legacy 1 alone is auto", "", "1", Auto},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(LegacyMimicryEnv, tc.legacy)
			t.Setenv(Env, tc.env)
			if got := FromEnv(); got != tc.want {
				t.Fatalf("FromEnv() = %q, want %q", got, tc.want)
			}
		})
	}
}
