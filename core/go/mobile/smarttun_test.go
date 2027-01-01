package mobile

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/smarttun"
	"github.com/upn-network/upn/core/go/internal/transportiface"
)

func TestDefaultSmartTunConfigJSON(t *testing.T) {
	out := DefaultSmartTunConfigJSON()
	want := smarttun.Config{Strategy: smarttun.StrategyDisorder, HandshakeMTU: 64, FakeTTL: 4, JunkCount: 0}
	var got smarttun.Config
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("default JSON %q: %v", out, err)
	}
	if got != want {
		t.Fatalf("DefaultSmartTunConfigJSON = %+v, want %+v", got, want)
	}
}

func TestNormalizeSmartTunConfigJSON(t *testing.T) {
	// Empty input is the Android default.
	out, err := NormalizeSmartTunConfigJSON("")
	if err != nil {
		t.Fatalf("normalize empty: %v", err)
	}
	if out != DefaultSmartTunConfigJSON() {
		t.Fatalf("normalize empty = %s, want %s", out, DefaultSmartTunConfigJSON())
	}
	// Unset fields take defaults; the strategy is trimmed and lower-cased.
	out, err = NormalizeSmartTunConfigJSON(`{"strategy":" Split ","handshake_mtu":0,"fake_ttl":0}`)
	if err != nil {
		t.Fatalf("normalize partial: %v", err)
	}
	var cfg smarttun.Config
	if err := json.Unmarshal([]byte(out), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg != (smarttun.Config{Strategy: smarttun.StrategySplit, HandshakeMTU: 64, FakeTTL: 4, JunkCount: 0}) {
		t.Fatalf("normalize partial = %+v", cfg)
	}
	// Out of range numbers are clamped.
	out, err = NormalizeSmartTunConfigJSON(`{"strategy":"junk","handshake_mtu":9999,"fake_ttl":999,"junk_count":999}`)
	if err != nil {
		t.Fatalf("normalize clamped: %v", err)
	}
	cfg = smarttun.Config{}
	_ = json.Unmarshal([]byte(out), &cfg)
	if cfg != (smarttun.Config{Strategy: smarttun.StrategyJunk, HandshakeMTU: 1200, FakeTTL: 64, JunkCount: 16}) {
		t.Fatalf("normalize clamped = %+v", cfg)
	}
	// Malformed JSON and unknown strategies are errors.
	for _, bad := range []string{"{", `{"strategy":"bogus"}`, "[]"} {
		if _, err := NormalizeSmartTunConfigJSON(bad); err == nil {
			t.Fatalf("NormalizeSmartTunConfigJSON(%q) succeeded, want error", bad)
		}
	}
}

// TestSmartTunSessionUsesShaper: a session with Config.SmartTunConfig set is a
// normal WebRTC TUN session (data flows through the tun channel) and the
// transport carries the shaper settings; "off" keeps the transport plain.
func TestSmartTunSessionUsesShaper(t *testing.T) {
	l := startListener(t, "alice", testToken)
	pj := profileJSON(t, profileURI(t, l, "alice", testToken, "pw"), "pw")
	cfg := testConfig(&fdRecorder{}, &eventRecorder{}, newSinkRecorder())
	cfg.SmartTunConfig = `{"strategy":"disorder","handshake_mtu":64,"fake_ttl":4}`
	s, err := Connect(pj, cfg)
	if err != nil {
		t.Fatalf("Connect(Smart TUN): %v", err)
	}
	defer s.Close()
	if s.transport.SmartTun == nil {
		t.Fatal("transport.SmartTun is nil with SmartTunConfig set")
	}
	if got := s.transport.SmartTun.Effective(smartTunPlatform); got.Strategy != smarttun.StrategyDisorder || got.HandshakeMTU != 64 {
		t.Fatalf("transport.SmartTun = %+v", got)
	}
	// Data plane works through the Smart TUN session.
	sink := s.cfg.TunSink.(*sinkRecorder)
	var info transportiface.SessionInfo
	if err := json.Unmarshal([]byte(s.Info()), &info); err != nil {
		t.Fatalf("Info JSON: %v", err)
	}
	var src, dst [4]byte
	copy(src[:], net.ParseIP(info.VPNIP).To4())
	dst = [4]byte{10, 88, 0, 1}
	pkt := ipv4Packet(src, dst, 0x2222, []byte("smart-tun-data"))
	if err := s.SendTun(pkt); err != nil {
		t.Fatalf("SendTun: %v", err)
	}
	if got := sink.waitPacket(t, 5*time.Second); len(got) == 0 {
		t.Fatal("no packet echoed through the Smart TUN session")
	}
	// "off" is plain TUN: the shaper is not attached.
	cfg2 := testConfig(&fdRecorder{}, &eventRecorder{}, newSinkRecorder())
	cfg2.SmartTunConfig = `{"strategy":"off"}`
	s2, err := Connect(pj, cfg2)
	if err != nil {
		t.Fatalf("Connect(off): %v", err)
	}
	defer s2.Close()
	if s2.transport.SmartTun != nil {
		t.Fatalf("transport.SmartTun = %+v with strategy off, want nil", s2.transport.SmartTun)
	}
	// Empty is plain TUN too.
	cfg3 := testConfig(&fdRecorder{}, &eventRecorder{}, newSinkRecorder())
	s3, err := Connect(pj, cfg3)
	if err != nil {
		t.Fatalf("Connect(plain): %v", err)
	}
	defer s3.Close()
	if s3.transport.SmartTun != nil {
		t.Fatalf("transport.SmartTun = %+v without SmartTunConfig, want nil", s3.transport.SmartTun)
	}
}

// TestSmartTunConfigInvalidFallsBackToDefaults: a corrupted SmartTunConfig
// value is logged and the Android defaults are used instead of plain TUN.
func TestSmartTunConfigInvalidFallsBackToDefaults(t *testing.T) {
	l := startListener(t, "alice", testToken)
	pj := profileJSON(t, profileURI(t, l, "alice", testToken, "pw"), "pw")
	cfg := testConfig(&fdRecorder{}, &eventRecorder{}, newSinkRecorder())
	cfg.SmartTunConfig = `{"strategy":"bogus"}`
	s, err := Connect(pj, cfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer s.Close()
	if s.transport.SmartTun == nil {
		t.Fatal("transport.SmartTun is nil after an invalid SmartTunConfig")
	}
	if got := s.transport.SmartTun.Effective(smartTunPlatform); got.Strategy != smarttun.StrategyDisorder {
		t.Fatalf("fallback strategy = %q, want disorder", got.Strategy)
	}
}

// TestTestSmartTunRealHandshake: the Android "Test" button runs a real Smart
// TUN WebRTC handshake to the profile's server and reports ok with the stage
// and RTT; every failure is ok=false with a stage and detail.
func TestTestSmartTunRealHandshake(t *testing.T) {
	l := startListener(t, "alice", testToken)
	pj := profileJSON(t, profileURI(t, l, "alice", testToken, "pw"), "pw")
	// The fake strategy sends a low-TTL fake ClientHello first; on loopback the
	// TTL never expires, so the in-process server would see the fake too (the
	// phase-1 tests cover it through a relay that drops the first datagram).
	for _, strategy := range []string{"split", "disorder", "junk", "auto"} {
		out := testSmartTun(pj, `{"strategy":"`+strategy+`","handshake_mtu":64}`, 8000, true)
		var res smartTunTestResult
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatalf("TestSmartTun(%s) JSON %q: %v", strategy, out, err)
		}
		if !res.OK {
			t.Fatalf("TestSmartTun(%s) = %+v, want ok", strategy, res)
		}
		if res.RTTMs < 1 || res.Stage != "data_plane_operational" || !strings.Contains(res.Detail, "strategy=") {
			t.Fatalf("TestSmartTun(%s) = %+v", strategy, res)
		}
	}
	// Malformed settings and profile are reported, not thrown.
	var res smartTunTestResult
	_ = json.Unmarshal([]byte(testSmartTun(pj, `{"strategy":"bogus"}`, 1000, true)), &res)
	if res.OK || res.Stage != "config" || res.Detail == "" {
		t.Fatalf("TestSmartTun(bad config) = %+v, want stage config", res)
	}
	res = smartTunTestResult{}
	_ = json.Unmarshal([]byte(testSmartTun("{", "", 1000, true)), &res)
	if res.OK || res.Stage != StageProfileInvalid || res.Detail == "" {
		t.Fatalf("TestSmartTun(bad profile) = %+v, want stage profile_invalid", res)
	}
	// A server that is gone fails with a stage and detail within the timeout.
	_ = l.Close()
	res = smartTunTestResult{}
	_ = json.Unmarshal([]byte(testSmartTun(pj, `{"strategy":"split","handshake_mtu":64}`, 1500, true)), &res)
	if res.OK || res.Detail == "" || res.Stage == "" {
		t.Fatalf("TestSmartTun(closed listener) = %+v, want ok=false with stage", res)
	}
}
