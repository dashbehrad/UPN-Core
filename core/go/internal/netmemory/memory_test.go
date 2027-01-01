package netmemory

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/smarttun"
)

func candidateNamed(t *testing.T, s Summary, key string) CandidateSummary {
	t.Helper()
	for _, c := range s.Candidates {
		if c.Candidate == key {
			return c
		}
	}
	t.Fatalf("candidate %q not in summary %+v", key, s)
	return CandidateSummary{}
}

func TestRecordSuccessFoldsLatencyIntoEMA(t *testing.T) {
	m := Open("")
	m.RecordSuccess("home", "203.0.113.5:3478", 100*time.Millisecond)
	s := m.Summary("home")
	if len(s.Candidates) != 1 {
		t.Fatalf("candidates = %d, want 1", len(s.Candidates))
	}
	c := s.Candidates[0]
	if c.OK != 1 || c.Fail != 0 || c.SuccessRate != 1 {
		t.Fatalf("candidate = %+v, want one success", c)
	}
	if math.Abs(c.EmaMs-100) > 0.01 {
		t.Fatalf("ema = %v, want 100", c.EmaMs)
	}
	if s.LastWinner != "203.0.113.5:3478" {
		t.Fatalf("last winner = %q", s.LastWinner)
	}
	// Second sample: EMA = 0.30*200 + 0.70*100 = 130.
	m.RecordSuccess("home", "203.0.113.5:3478", 200*time.Millisecond)
	c = m.Summary("home").Candidates[0]
	if c.OK != 2 || math.Abs(c.EmaMs-130) > 0.01 {
		t.Fatalf("after second sample: %+v, want ema 130", c)
	}
	// A zero latency still counts as a sample (0.5 ms floor).
	m.RecordSuccess("home", "203.0.113.5:8443", 0)
	c = candidateNamed(t, m.Summary("home"), "203.0.113.5:8443")
	if math.Abs(c.EmaMs-0.5) > 0.01 || c.OK != 1 {
		t.Fatalf("zero latency sample = %+v, want ema 0.5", c)
	}
}

func TestRecordFailureDoublesCooldownAndCapsIt(t *testing.T) {
	m := Open("")
	key := "203.0.113.5:3478"
	wantSecs := []int64{15, 30, 60, 120, 120}
	for i, want := range wantSecs {
		m.RecordFailure("home", key)
		s := m.Summary("home")
		c := s.Candidates[0]
		if c.Fail != i+1 {
			t.Fatalf("after %d failures: fail = %d", i+1, c.Fail)
		}
		if !c.Cooling {
			t.Fatalf("after %d failures: candidate is not cooling", i+1)
		}
		if c.CooldownMs < (want-1)*1000 || c.CooldownMs > want*1000 {
			t.Fatalf("after %d failures: cooldown_ms = %d, want about %d s", i+1, c.CooldownMs, want)
		}
	}
	// A success clears the cooldown and the failure streak.
	m.RecordSuccess("home", key, 40*time.Millisecond)
	c := m.Summary("home").Candidates[0]
	if c.Cooling || c.CooldownMs != 0 || c.OK != 1 || c.Fail != 5 {
		t.Fatalf("after success: %+v, want cooling cleared and 5 failures kept", c)
	}
	m.RecordFailure("home", key)
	c = m.Summary("home").Candidates[0]
	if c.CooldownMs > 16*1000 {
		t.Fatalf("streak was not reset by the success: cooldown_ms = %d, want about 15000", c.CooldownMs)
	}
}

func TestOrderPutsWinnerFirstAndCoolingLast(t *testing.T) {
	m := Open("")
	const a, b, c = "203.0.113.5:3478", "203.0.113.5:8443", "203.0.113.5:2053"
	m.RecordSuccess("home", a, 200*time.Millisecond)
	m.RecordSuccess("home", b, 50*time.Millisecond)
	m.RecordFailure("home", c)

	got := m.Order("home", []string{a, b, c}, "")
	want := []string{b, a, c}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("order = %v, want %v (last winner first, then success rate, cooling last)", got, want)
	}
	// An unknown endpoint is tried after the ones that have succeeded and
	// before the cooling one.
	const d = "203.0.113.5:443"
	got = m.Order("home", []string{a, b, c, d}, "")
	want = []string{b, a, d, c}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("order with unknown = %v, want %v", got, want)
	}
	// A new winner moves to the front.
	m.RecordSuccess("home", c, 80*time.Millisecond)
	got = m.Order("home", []string{a, b, c}, "")
	if got[0] != c {
		t.Fatalf("order after new winner = %v, want %s first", got, c)
	}
	// Other networks do not share the learning.
	if s := m.Summary("office"); len(s.Candidates) != 0 || s.LastWinner != "" {
		t.Fatalf("office summary = %+v, want empty", s)
	}
}

func TestStrictLockReturnsOnlyMatchedEndpoint(t *testing.T) {
	m := Open("")
	const a, b = "203.0.113.5:3478", "203.0.113.9:8443"
	// Even though the memory prefers b, the lock forces a alone.
	m.RecordSuccess("home", b, 20*time.Millisecond)
	for _, lock := range []string{"3478", a, "203.0.113.5"} {
		got := m.Order("home", []string{a, b}, lock)
		if len(got) != 1 || got[0] != a {
			t.Fatalf("lock %q: order = %v, want only %s", lock, got, a)
		}
	}
	if err := m.SetLock("8443"); err != nil {
		t.Fatalf("SetLock: %v", err)
	}
	got := m.Order("home", []string{a, b}, "")
	if len(got) != 1 || got[0] != b {
		t.Fatalf("persisted lock: order = %v, want only %s", got, b)
	}
}

func TestUnmatchedLockFallsBackToAutomaticOrdering(t *testing.T) {
	m := Open("")
	const a, b = "203.0.113.5:3478", "203.0.113.5:8443"
	m.RecordSuccess("home", b, 20*time.Millisecond)
	got := m.Order("home", []string{a, b}, "9999")
	if len(got) != 2 || got[0] != b || got[1] != a {
		t.Fatalf("unmatched lock order = %v, want automatic [%s %s]", got, b, a)
	}
	got = m.Order("home", []string{a, b}, "198.51.100.9:8443")
	if len(got) != 2 || got[0] != b {
		t.Fatalf("unmatched host lock order = %v, want automatic [%s %s]", got, b, a)
	}
}

func TestMatchLock(t *testing.T) {
	cases := []struct {
		lock, candidate string
		want            bool
	}{
		{"8443", "203.0.113.5:8443", true},
		{"8443", "203.0.113.5:3478", false},
		{"203.0.113.5:8443", "203.0.113.5:8443", true},
		{"203.0.113.5", "203.0.113.5:8443", true},
		{"203.0.113.6", "203.0.113.5:8443", false},
		{"", "203.0.113.5:8443", false},
		{"8443", "", false},
	}
	for _, tc := range cases {
		if got := MatchLock(tc.lock, tc.candidate); got != tc.want {
			t.Errorf("MatchLock(%q, %q) = %v, want %v", tc.lock, tc.candidate, got, tc.want)
		}
	}
}

func TestNormalizeLock(t *testing.T) {
	ok := map[string]string{
		"":                      "",
		"  ":                    "",
		"auto":                  "",
		" AUTO ":                "",
		"none":                  "",
		"8443":                  "8443",
		" 203.0.113.5:8443":     "203.0.113.5:8443",
		strings.Repeat("1", 64): strings.Repeat("1", 64),
	}
	for in, want := range ok {
		got, err := NormalizeLock(in)
		if err != nil || got != want {
			t.Errorf("NormalizeLock(%q) = %q, %v; want %q, nil", in, got, err, want)
		}
	}
	for _, bad := range []string{strings.Repeat("1", 65), "8443 8443", "a\tb"} {
		if _, err := NormalizeLock(bad); err == nil {
			t.Errorf("NormalizeLock(%q) succeeded, want an error", bad)
		}
	}
}

func TestPersistenceAcrossOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "endpoint-memory.json")
	m := Open(path)
	m.RecordSuccess("wlan0:192.168.1.1", "203.0.113.5:8443", 60*time.Millisecond)
	m.RecordFailure("wlan0:192.168.1.1", "203.0.113.5:3478")
	if err := m.SetLock("8443"); err != nil {
		t.Fatalf("SetLock: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("memory file: %v", err)
	}

	again := Open(path)
	s := again.Summary("wlan0:192.168.1.1")
	if s.Lock != "8443" {
		t.Fatalf("lock after reopen = %q, want 8443", s.Lock)
	}
	if s.LastWinner != "203.0.113.5:8443" || len(s.Candidates) != 2 {
		t.Fatalf("summary after reopen = %+v", s)
	}
	if s.Candidates[0].Candidate != "203.0.113.5:8443" || s.Candidates[0].OK != 1 {
		t.Fatalf("first candidate after reopen = %+v", s.Candidates[0])
	}
	if s.Candidates[1].Cooling != true {
		t.Fatalf("failed candidate lost its cooldown: %+v", s.Candidates[1])
	}

	// Clearing the lock is persisted too.
	if err := again.SetLock("auto"); err != nil {
		t.Fatalf("SetLock(auto): %v", err)
	}
	if s := Open(path).Summary("wlan0:192.168.1.1"); s.Lock != "" {
		t.Fatalf("lock after clear = %q, want empty", s.Lock)
	}
}

func TestOpenIgnoresUnreadableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "endpoint-memory.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := Open(path)
	if s := m.Summary("home"); len(s.Candidates) != 0 {
		t.Fatalf("summary of unreadable file = %+v, want empty", s)
	}
	m.RecordSuccess("home", "203.0.113.5:8443", time.Millisecond)
	if s := m.Summary("home"); len(s.Candidates) != 1 {
		t.Fatalf("memory did not recover after an unreadable file: %+v", s)
	}
}

func TestNilMemoryIsSafe(t *testing.T) {
	var m *Memory
	m.RecordSuccess("home", "203.0.113.5:8443", time.Millisecond)
	m.RecordFailure("home", "203.0.113.5:3478")
	if err := m.SetLock("8443"); err != nil {
		t.Fatalf("nil SetLock: %v", err)
	}
	m.Forget("home")
	got := m.Order("home", []string{"a:1", "b:2"}, "1")
	if len(got) != 2 || got[0] != "a:1" {
		t.Fatalf("nil order = %v", got)
	}
	if s := m.Summary("home"); s.Network != "home" || s.Candidates == nil || len(s.Candidates) != 0 {
		t.Fatalf("nil summary = %+v", s)
	}
	if d := m.Stagger("home", "a:1"); d != DefaultStagger {
		t.Fatalf("nil stagger = %v, want %v", d, DefaultStagger)
	}
	if d := m.AttemptTimeout("home", "a:1", 9*time.Second); d != 9*time.Second {
		t.Fatalf("nil attempt timeout = %v, want 9s", d)
	}
}

func TestSummaryFillsOrder(t *testing.T) {
	m := Open("")
	m.RecordSuccess("home", "203.0.113.5:3478", 200*time.Millisecond)
	m.RecordSuccess("home", "203.0.113.5:8443", 50*time.Millisecond)
	s := m.Summary("home")
	if len(s.Candidates) != 2 || s.Candidates[0].Candidate != "203.0.113.5:8443" || s.Candidates[1].Candidate != "203.0.113.5:3478" {
		t.Fatalf("summary order = %+v", s.Candidates)
	}
	if s.Candidates[0].Order != 0 || s.Candidates[1].Order != 1 {
		t.Fatalf("summary order indexes = %d, %d", s.Candidates[0].Order, s.Candidates[1].Order)
	}
	if s.Candidates[0].SuccessRate != 1 || s.Candidates[1].SuccessRate != 1 {
		t.Fatalf("success rates = %v, %v", s.Candidates[0].SuccessRate, s.Candidates[1].SuccessRate)
	}
}

func TestStaggerAndAttemptTimeoutFollowEMA(t *testing.T) {
	m := Open("")
	const key = "203.0.113.5:3478"
	if d := m.Stagger("home", key); d != DefaultStagger {
		t.Fatalf("unknown stagger = %v, want %v", d, DefaultStagger)
	}
	if d := m.AttemptTimeout("home", key, 30*time.Second); d != 30*time.Second {
		t.Fatalf("unknown attempt timeout = %v, want 30s", d)
	}

	m.RecordSuccess("home", key, 100*time.Millisecond)
	if d := m.Stagger("home", key); d != MinStagger {
		t.Fatalf("stagger at 100 ms EMA = %v, want %v", d, MinStagger)
	}
	if d := m.AttemptTimeout("home", key, 30*time.Second); d != MinAttemptTimeout {
		t.Fatalf("attempt timeout at 100 ms EMA = %v, want %v", d, MinAttemptTimeout)
	}

	m.RecordSuccess("home", key, 1000*time.Millisecond)
	ema := m.Summary("home").Candidates[0].EmaMs
	if math.Abs(ema-370) > 0.01 { // 0.30*1000 + 0.70*100
		t.Fatalf("ema = %v, want 370", ema)
	}
	wantStagger := time.Duration(ema*2*float64(time.Millisecond) + 0.5)
	if d := m.Stagger("home", key); d != wantStagger || d != 740*time.Millisecond {
		t.Fatalf("stagger = %v, want 2x EMA %v", d, wantStagger)
	}
	// 4x the 370 ms EMA is below MinAttemptTimeout, so the floor applies.
	if d := m.AttemptTimeout("home", key, 30*time.Second); d != MinAttemptTimeout {
		t.Fatalf("attempt timeout at 370 ms EMA = %v, want %v", d, MinAttemptTimeout)
	}
	// A base shorter than the adaptive value wins.
	if d := m.AttemptTimeout("home", key, 2*time.Second); d != 2*time.Second {
		t.Fatalf("attempt timeout with short base = %v, want 2s", d)
	}

	m.RecordSuccess("home", key, 5000*time.Millisecond)
	ema = m.Summary("home").Candidates[0].EmaMs
	if math.Abs(ema-1759) > 0.01 { // 0.30*5000 + 0.70*370
		t.Fatalf("ema = %v, want 1759", ema)
	}
	if d := m.Stagger("home", key); d != MaxStagger {
		t.Fatalf("stagger at slow EMA = %v, want %v", d, MaxStagger)
	}
	wantTimeout := time.Duration(ema*4*float64(time.Millisecond) + 0.5)
	if d := m.AttemptTimeout("home", key, 30*time.Second); d != wantTimeout {
		t.Fatalf("attempt timeout = %v, want 4x EMA %v", d, wantTimeout)
	}
}

func TestForgetAndDisabled(t *testing.T) {
	m := Open("")
	m.RecordSuccess("home", "203.0.113.5:8443", time.Millisecond)
	m.Forget("home")
	if s := m.Summary("home"); len(s.Candidates) != 0 {
		t.Fatalf("after Forget: %+v", s)
	}
	for _, v := range []string{"0", "off", "FALSE", " no "} {
		t.Setenv(OffEnv, v)
		if !Disabled() {
			t.Errorf("Disabled() with %s=%q = false, want true", OffEnv, v)
		}
	}
	for _, v := range []string{"", "1", "on", "yes"} {
		t.Setenv(OffEnv, v)
		if Disabled() {
			t.Errorf("Disabled() with %s=%q = true, want false", OffEnv, v)
		}
	}
}

func TestClientHelloProfilePersistsAcrossOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "endpoint-memory.json")
	m := Open(path)
	if got := m.ClientHello(); got != "" {
		t.Fatalf("fresh ClientHello = %q, want empty", got)
	}
	if err := m.SetClientHello("firefox"); err != nil {
		t.Fatalf("SetClientHello: %v", err)
	}
	if got := Open(path).ClientHello(); got != "firefox" {
		t.Fatalf("ClientHello after reopen = %q, want firefox", got)
	}
	if got := Open(path).Summary("home").ClientHello; got != "firefox" {
		t.Fatalf("summary ClientHello = %q, want firefox", got)
	}
	// The profile lives next to the endpoint lock and survives lock changes.
	if err := m.SetLock("8443"); err != nil {
		t.Fatalf("SetLock: %v", err)
	}
	if got := Open(path).ClientHello(); got != "firefox" {
		t.Fatalf("ClientHello after SetLock = %q, want firefox", got)
	}
	if err := m.SetClientHello("auto"); err != nil {
		t.Fatalf("SetClientHello(auto): %v", err)
	}
	if got := Open(path).ClientHello(); got != "auto" {
		t.Fatalf("ClientHello after auto = %q, want auto", got)
	}
	var nilMem *Memory
	if err := nilMem.SetClientHello("chrome"); err != nil {
		t.Fatalf("nil SetClientHello: %v", err)
	}
	if got := nilMem.ClientHello(); got != "" {
		t.Fatalf("nil ClientHello = %q, want empty", got)
	}
}

func TestModeAndSmartTunPersistAcrossOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "endpoint-memory.json")
	m := Open(path)
	if got := m.Mode(); got != "" {
		t.Fatalf("fresh Mode = %q, want empty", got)
	}
	if got := m.SmartTun(); got != nil {
		t.Fatalf("fresh SmartTun = %+v, want nil", got)
	}
	if err := m.SetMode(" smart_tun "); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	cfg := smarttun.Config{Strategy: smarttun.StrategyFake, HandshakeMTU: 64, FakeTTL: 4, JunkCount: 2}
	if err := m.SetSmartTun(&cfg); err != nil {
		t.Fatalf("SetSmartTun: %v", err)
	}
	again := Open(path)
	if got := again.Mode(); got != "smart_tun" {
		t.Fatalf("Mode after reopen = %q, want smart_tun", got)
	}
	got := again.SmartTun()
	if got == nil || *got != cfg {
		t.Fatalf("SmartTun after reopen = %+v, want %+v", got, cfg)
	}
	// The returned config is a copy: changing it does not change the memory.
	got.FakeTTL = 9
	if got := again.SmartTun(); got == nil || got.FakeTTL != 4 {
		t.Fatalf("SmartTun after mutating the copy = %+v, want TTL 4", got)
	}
	// Mode and SmartTun survive unrelated writes, and each other.
	if err := again.SetLock("8443"); err != nil {
		t.Fatalf("SetLock: %v", err)
	}
	reopened := Open(path)
	if reopened.Mode() != "smart_tun" || reopened.SmartTun() == nil || *reopened.SmartTun() != cfg {
		t.Fatalf("after SetLock: mode=%q smart_tun=%+v", reopened.Mode(), reopened.SmartTun())
	}
	if err := reopened.SetMode("tun"); err != nil {
		t.Fatalf("SetMode(tun): %v", err)
	}
	if got := Open(path).SmartTun(); got == nil || *got != cfg {
		t.Fatalf("SmartTun after SetMode = %+v, want %+v", got, cfg)
	}
	// nil clears the stored Smart TUN config.
	if err := reopened.SetSmartTun(nil); err != nil {
		t.Fatalf("SetSmartTun(nil): %v", err)
	}
	if got := Open(path); got.SmartTun() != nil || got.Mode() != "tun" {
		t.Fatalf("after SetSmartTun(nil): smart_tun=%+v mode=%q", got.SmartTun(), got.Mode())
	}
	var nilMem *Memory
	if err := nilMem.SetMode("tun"); err != nil {
		t.Fatalf("nil SetMode: %v", err)
	}
	if err := nilMem.SetSmartTun(&cfg); err != nil {
		t.Fatalf("nil SetSmartTun: %v", err)
	}
	if nilMem.Mode() != "" || nilMem.SmartTun() != nil {
		t.Fatalf("nil memory returned mode=%q smart_tun=%+v", nilMem.Mode(), nilMem.SmartTun())
	}
}

// TestLegacyDesyncModeIsMigratedToSmartTun covers the settings file written
// by UPN 2.0 before Smart TUN: the standalone "desync" mode was replaced by
// Smart TUN, so the stored mode reads back as "smart_tun" (and the file is
// rewritten with the new name on the next save). The old "desync" settings
// block is ignored; Smart TUN settings come from the "smart_tun" key.
func TestLegacyDesyncModeIsMigratedToSmartTun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "endpoint-memory.json")
	legacy := `{"version":2,"mode":"desync","desync":{"mode":"fake","split_mode":"sni","fake_sni":"www.google.com","ttl":3,"dns":"1.1.1.1"},"smart_tun":{"strategy":"disorder","handshake_mtu":64,"fake_ttl":5,"junk_count":1}}`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	m := Open(path)
	if got := m.Mode(); got != ModeSmartTun {
		t.Fatalf("legacy mode = %q, want %q", got, ModeSmartTun)
	}
	got := m.SmartTun()
	if got == nil || got.Strategy != smarttun.StrategyDisorder || got.HandshakeMTU != 64 || got.FakeTTL != 5 || got.JunkCount != 1 {
		t.Fatalf("SmartTun from file = %+v", got)
	}
	if err := m.SetMode(ModeSmartTun); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"mode": "desync"`) || strings.Contains(string(raw), `"desync"`) {
		t.Fatalf("saved file still carries desync: %s", raw)
	}
	if !strings.Contains(string(raw), `"mode": "smart_tun"`) || !strings.Contains(string(raw), `"smart_tun"`) {
		t.Fatalf("saved file is missing smart_tun: %s", raw)
	}
	// A legacy file with no smart_tun block reads the defaults (nil).
	path2 := filepath.Join(t.TempDir(), "old.json")
	if err := os.WriteFile(path2, []byte(`{"version":2,"mode":"desync","desync":{"mode":"fake"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m2 := Open(path2)
	if m2.Mode() != ModeSmartTun || m2.SmartTun() != nil {
		t.Fatalf("legacy-only file: mode=%q smart_tun=%+v", m2.Mode(), m2.SmartTun())
	}
}
