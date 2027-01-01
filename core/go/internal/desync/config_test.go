package desync

import (
	"errors"
	"testing"
)

func TestModeStrings(t *testing.T) {
	// These exact strings are stored in settings and sent over IPC.
	want := map[Mode]string{
		ModeAuto:     "auto",
		ModeSplit:    "split",
		ModeDisorder: "disorder",
		ModeFake:     "fake",
		ModeOff:      "off",
	}
	for mode, s := range want {
		if string(mode) != s {
			t.Errorf("mode %v has string %q, want %q", mode, mode, s)
		}
	}
	if len(want) != 5 {
		t.Errorf("got %d modes, want 5", len(want))
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Mode != ModeAuto {
		t.Errorf("default Mode = %q, want auto", cfg.Mode)
	}
	if cfg.SplitMode != "sni" {
		t.Errorf("default SplitMode = %q, want sni", cfg.SplitMode)
	}
	if cfg.FakeSNI != "www.google.com" {
		t.Errorf("default FakeSNI = %q, want www.google.com", cfg.FakeSNI)
	}
	if cfg.TTL != 8 {
		t.Errorf("default TTL = %d, want 8", cfg.TTL)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("DefaultConfig().Validate() = %v, want nil", err)
	}
}

func TestNormalize(t *testing.T) {
	if got := (Config{}).Normalize(); got != DefaultConfig() {
		t.Errorf("zero Config normalized to %+v, want %+v", got, DefaultConfig())
	}
	// Set fields are kept as they are (but trimmed and lower-cased).
	got := Config{Mode: " SPLIT ", SplitMode: " Chunk:64 ", FakeSNI: " example.org ", TTL: 3}.Normalize()
	want := Config{Mode: ModeSplit, SplitMode: "chunk:64", FakeSNI: "example.org", TTL: 3}
	if got != want {
		t.Errorf("Normalize = %+v, want %+v", got, want)
	}
	// Unknown values are left for Validate to reject.
	bad := Config{Mode: "nope", SplitMode: "nope", FakeSNI: "1.1.1.1", TTL: 0}.Normalize()
	if bad.Mode != "nope" || bad.SplitMode != "nope" || bad.FakeSNI != "1.1.1.1" || bad.TTL != DefaultTTL {
		t.Errorf("Normalize changed set values: %+v", bad)
	}
	if err := bad.Validate(); !errors.Is(err, ErrUnknownMode) {
		t.Errorf("Validate of unknown mode = %v, want ErrUnknownMode", err)
	}
}

func TestValidate(t *testing.T) {
	base := func() Config { return DefaultConfig() }

	tests := []struct {
		name string
		cfg  Config
		want error
	}{
		{"default", base(), nil},
		{"split sni", Config{Mode: ModeSplit, SplitMode: "sni", FakeSNI: DefaultFakeSNI, TTL: 8}, nil},
		{"disorder random", Config{Mode: ModeDisorder, SplitMode: "random", FakeSNI: DefaultFakeSNI, TTL: 8}, nil},
		{"fake valid sni", Config{Mode: ModeFake, SplitMode: "none", FakeSNI: "example.org", TTL: 1}, nil},
		{"off with empty fake sni", Config{Mode: ModeOff, SplitMode: "none", FakeSNI: "", TTL: 64}, nil},
		{"off with invalid fake sni", Config{Mode: ModeOff, SplitMode: "none", FakeSNI: "1.1.1.1", TTL: 64}, ErrInvalidFakeSNI},
		{"split chunk", Config{Mode: ModeSplit, SplitMode: "chunk", FakeSNI: DefaultFakeSNI, TTL: 8}, nil},
		{"split chunk 255", Config{Mode: ModeSplit, SplitMode: "chunk:255", FakeSNI: DefaultFakeSNI, TTL: 8}, nil},
		{"split chunk 0", Config{Mode: ModeSplit, SplitMode: "chunk:0", FakeSNI: DefaultFakeSNI, TTL: 8}, ErrUnsupportedSplitMode},
		{"split chunk 256", Config{Mode: ModeSplit, SplitMode: "chunk:256", FakeSNI: DefaultFakeSNI, TTL: 8}, ErrUnsupportedSplitMode},
		{"split chunk bad", Config{Mode: ModeSplit, SplitMode: "chunk:x", FakeSNI: DefaultFakeSNI, TTL: 8}, ErrUnsupportedSplitMode},
		{"first-byte", Config{Mode: ModeDisorder, SplitMode: "first-byte", FakeSNI: DefaultFakeSNI, TTL: 8}, nil},
		{"none", Config{Mode: ModeDisorder, SplitMode: "none", FakeSNI: DefaultFakeSNI, TTL: 8}, nil},
		{"bad split mode", Config{Mode: ModeSplit, SplitMode: "bogus", FakeSNI: DefaultFakeSNI, TTL: 8}, ErrUnsupportedSplitMode},
		{"empty split mode", Config{Mode: ModeSplit, SplitMode: "", FakeSNI: DefaultFakeSNI, TTL: 8}, ErrUnsupportedSplitMode},
		{"ttl zero", Config{Mode: ModeSplit, SplitMode: "sni", FakeSNI: DefaultFakeSNI, TTL: 0}, ErrInvalidTTL},
		{"unknown mode", Config{Mode: "bogus", SplitMode: "sni", FakeSNI: DefaultFakeSNI, TTL: 8}, ErrUnknownMode},
		{"empty mode", Config{Mode: "", SplitMode: "sni", FakeSNI: DefaultFakeSNI, TTL: 8}, ErrUnknownMode},
		{"fake empty sni", Config{Mode: ModeFake, SplitMode: "sni", FakeSNI: "", TTL: 8}, ErrInvalidFakeSNI},
		{"fake ip sni", Config{Mode: ModeFake, SplitMode: "sni", FakeSNI: "1.1.1.1", TTL: 8}, ErrInvalidFakeSNI},
		{"fake ipv6 sni", Config{Mode: ModeFake, SplitMode: "sni", FakeSNI: "::1", TTL: 8}, ErrInvalidFakeSNI},
		{"auto empty sni", Config{Mode: ModeAuto, SplitMode: "sni", FakeSNI: "", TTL: 8}, ErrInvalidFakeSNI},
		{"auto space sni", Config{Mode: ModeAuto, SplitMode: "sni", FakeSNI: "bad host", TTL: 8}, ErrInvalidFakeSNI},
		{"auto long sni", Config{Mode: ModeAuto, SplitMode: "sni", FakeSNI: string(make([]byte, 254)), TTL: 8}, ErrInvalidFakeSNI},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if tc.want == nil {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Errorf("Validate() = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestNormalizeThenValidateAcceptsZeroConfig(t *testing.T) {
	if err := (Config{}).Normalize().Validate(); err != nil {
		t.Errorf("zero Config after Normalize: Validate() = %v, want nil", err)
	}
}
