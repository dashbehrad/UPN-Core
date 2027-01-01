package desync

import (
	"encoding/json"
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
	if cfg.TTL != 3 {
		t.Errorf("default TTL = %d, want 3", cfg.TTL)
	}
	if cfg.DNS != "1.1.1.1" {
		t.Errorf("default DNS = %q, want 1.1.1.1", cfg.DNS)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("DefaultConfig().Validate() = %v, want nil", err)
	}
}

// TestDefaultConfigForGOOS: Windows defaults to disorder (the fake path is not
// verified on a real machine yet); every other platform keeps auto.
func TestDefaultConfigForGOOS(t *testing.T) {
	win := DefaultConfigForGOOS("windows")
	if win.Mode != ModeDisorder {
		t.Errorf("DefaultConfigForGOOS(windows).Mode = %q, want disorder", win.Mode)
	}
	if win.SplitMode != "sni" || win.FakeSNI != DefaultFakeSNI || win.TTL != DefaultTTL || win.DNS != DefaultDNS {
		t.Errorf("DefaultConfigForGOOS(windows) = %+v, want the DefaultConfig fields with mode disorder", win)
	}
	if err := win.Validate(); err != nil {
		t.Errorf("DefaultConfigForGOOS(windows).Validate() = %v, want nil", err)
	}
	for _, goos := range []string{"linux", "android", "darwin", "freebsd", ""} {
		if got := DefaultConfigForGOOS(goos); got != DefaultConfig() {
			t.Errorf("DefaultConfigForGOOS(%q) = %+v, want %+v", goos, got, DefaultConfig())
		}
	}
}

func TestNormalize(t *testing.T) {
	if got := (Config{}).Normalize(); got != DefaultConfig() {
		t.Errorf("zero Config normalized to %+v, want %+v", got, DefaultConfig())
	}
	// Set fields are kept as they are (but trimmed and lower-cased).
	got := Config{Mode: " SPLIT ", SplitMode: " Chunk:64 ", FakeSNI: " example.org ", TTL: 3, DNS: " 1.1.1.1 "}.Normalize()
	want := Config{Mode: ModeSplit, SplitMode: "chunk:64", FakeSNI: "example.org", TTL: 3, DNS: "1.1.1.1"}
	if got != want {
		t.Errorf("Normalize = %+v, want %+v", got, want)
	}
	// Unknown values are left for Validate to reject.
	bad := Config{Mode: "nope", SplitMode: "nope", FakeSNI: "1.1.1.1", TTL: 0}.Normalize()
	if bad.Mode != "nope" || bad.SplitMode != "nope" || bad.FakeSNI != "1.1.1.1" || bad.TTL != DefaultTTL || bad.DNS != DefaultDNS {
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
		{"split sni", Config{Mode: ModeSplit, SplitMode: "sni", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: DefaultDNS}, nil},
		{"disorder random", Config{Mode: ModeDisorder, SplitMode: "random", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: DefaultDNS}, nil},
		{"fake valid sni", Config{Mode: ModeFake, SplitMode: "none", FakeSNI: "example.org", TTL: 1, DNS: DefaultDNS}, nil},
		{"off with empty fake sni", Config{Mode: ModeOff, SplitMode: "none", FakeSNI: "", TTL: 64, DNS: DefaultDNS}, nil},
		{"off with invalid fake sni", Config{Mode: ModeOff, SplitMode: "none", FakeSNI: "1.1.1.1", TTL: 64, DNS: DefaultDNS}, ErrInvalidFakeSNI},
		{"split chunk", Config{Mode: ModeSplit, SplitMode: "chunk", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: DefaultDNS}, nil},
		{"split chunk 255", Config{Mode: ModeSplit, SplitMode: "chunk:255", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: DefaultDNS}, nil},
		{"split chunk 0", Config{Mode: ModeSplit, SplitMode: "chunk:0", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: DefaultDNS}, ErrUnsupportedSplitMode},
		{"split chunk 256", Config{Mode: ModeSplit, SplitMode: "chunk:256", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: DefaultDNS}, ErrUnsupportedSplitMode},
		{"split chunk bad", Config{Mode: ModeSplit, SplitMode: "chunk:x", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: DefaultDNS}, ErrUnsupportedSplitMode},
		{"first-byte", Config{Mode: ModeDisorder, SplitMode: "first-byte", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: DefaultDNS}, nil},
		{"none", Config{Mode: ModeDisorder, SplitMode: "none", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: DefaultDNS}, nil},
		{"bad split mode", Config{Mode: ModeSplit, SplitMode: "bogus", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: DefaultDNS}, ErrUnsupportedSplitMode},
		{"empty split mode", Config{Mode: ModeSplit, SplitMode: "", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: DefaultDNS}, ErrUnsupportedSplitMode},
		{"ttl zero", Config{Mode: ModeSplit, SplitMode: "sni", FakeSNI: DefaultFakeSNI, TTL: 0, DNS: DefaultDNS}, ErrInvalidTTL},
		{"unknown mode", Config{Mode: "bogus", SplitMode: "sni", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: DefaultDNS}, ErrUnknownMode},
		{"empty mode", Config{Mode: "", SplitMode: "sni", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: DefaultDNS}, ErrUnknownMode},
		{"fake empty sni", Config{Mode: ModeFake, SplitMode: "sni", FakeSNI: "", TTL: 8, DNS: DefaultDNS}, ErrInvalidFakeSNI},
		{"fake ip sni", Config{Mode: ModeFake, SplitMode: "sni", FakeSNI: "1.1.1.1", TTL: 8, DNS: DefaultDNS}, ErrInvalidFakeSNI},
		{"fake ipv6 sni", Config{Mode: ModeFake, SplitMode: "sni", FakeSNI: "::1", TTL: 8, DNS: DefaultDNS}, ErrInvalidFakeSNI},
		{"auto empty sni", Config{Mode: ModeAuto, SplitMode: "sni", FakeSNI: "", TTL: 8, DNS: DefaultDNS}, ErrInvalidFakeSNI},
		{"auto space sni", Config{Mode: ModeAuto, SplitMode: "sni", FakeSNI: "bad host", TTL: 8, DNS: DefaultDNS}, ErrInvalidFakeSNI},
		{"auto long sni", Config{Mode: ModeAuto, SplitMode: "sni", FakeSNI: string(make([]byte, 254)), TTL: 8, DNS: DefaultDNS}, ErrInvalidFakeSNI},
		{"dns other ipv4", Config{Mode: ModeAuto, SplitMode: "sni", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: "1.1.1.1"}, nil},
		{"dns empty", Config{Mode: ModeAuto, SplitMode: "sni", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: ""}, ErrInvalidDNS},
		{"dns host name", Config{Mode: ModeAuto, SplitMode: "sni", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: "dns.google"}, ErrInvalidDNS},
		{"dns ipv6", Config{Mode: ModeAuto, SplitMode: "sni", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: "2620:fe::fe"}, ErrInvalidDNS},
		{"dns ipv4-mapped ipv6", Config{Mode: ModeAuto, SplitMode: "sni", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: "::ffff:9.9.9.9"}, ErrInvalidDNS},
		{"dns with port", Config{Mode: ModeAuto, SplitMode: "sni", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: "9.9.9.9:53"}, ErrInvalidDNS},
		{"dns with prefix", Config{Mode: ModeAuto, SplitMode: "sni", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: "9.9.9.9/32"}, ErrInvalidDNS},
		{"dns with zone", Config{Mode: ModeAuto, SplitMode: "sni", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: "9.9.9.9%eth0"}, ErrInvalidDNS},
		{"dns with space", Config{Mode: ModeAuto, SplitMode: "sni", FakeSNI: DefaultFakeSNI, TTL: 8, DNS: " 9.9.9.9"}, ErrInvalidDNS},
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

// TestConfigJSON: the DNS field is part of the stored/IPC JSON and an empty
// DNS is omitted, so old stored configurations still parse.
func TestConfigJSON(t *testing.T) {
	cfg := DefaultConfig()
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"mode":"auto","split_mode":"sni","fake_sni":"www.google.com","ttl":3,"dns":"1.1.1.1"}` {
		t.Errorf("DefaultConfig JSON = %s", b)
	}
	var old Config
	if err := json.Unmarshal([]byte(`{"mode":"split","split_mode":"sni","fake_sni":"www.google.com","ttl":4}`), &old); err != nil {
		t.Fatal(err)
	}
	if old.DNS != "" {
		t.Errorf("DNS of a config without the field = %q, want empty", old.DNS)
	}
	if got := old.Normalize(); got.DNS != DefaultDNS {
		t.Errorf("Normalize of a config without DNS = %+v, want DNS %s", got, DefaultDNS)
	}
	empty := Config{Mode: ModeOff, SplitMode: "none", FakeSNI: DefaultFakeSNI, TTL: 1, DNS: ""}
	b, err = json.Marshal(empty)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"mode":"off","split_mode":"none","fake_sni":"www.google.com","ttl":1}` {
		t.Errorf("empty DNS JSON = %s, want the dns field omitted", b)
	}
}
