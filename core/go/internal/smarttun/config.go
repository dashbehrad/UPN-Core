// Package smarttun is the Smart TUN shaping layer of UPN.
//
// Smart TUN is the regular WebRTC TUN mode (the tunnel to the user's own
// server, TUN adapter, gateway DNS) with one addition: the outer UDP socket
// that carries the WebRTC/DTLS traffic to the server is wrapped by a shaper
// that reshapes the DTLS handshake on its way out. The handshake is
// fragmented into small DTLS records (small handshake MTU), the fragments of
// one message can be sent in reverse order, and before the first handshake
// datagram a few random "junk" datagrams and a low-TTL fake ClientHello can
// be sent. All of it happens on the application's own UDP socket: no raw
// socket, no root, on Windows and on Android.
//
// Nothing here changes the tunnel: STUN and application data datagrams pass
// through untouched, the exit IP stays the server's IP, and the server is the
// unmodified UPN server (pion/dtls reassembles fragmented handshake messages
// and accepts them out of order, RFC 6347 §4.2.3).
package smarttun

import (
	"fmt"
	"strings"
)

// Strategy is the handshake shaping strategy.
type Strategy string

const (
	// StrategyOff is the plain TUN mode: no handshake MTU change, no
	// shaping, the socket is not wrapped.
	StrategyOff Strategy = "off"
	// StrategySplit fragments the DTLS handshake into small records (the
	// configured handshake MTU). Nothing else is changed.
	StrategySplit Strategy = "split"
	// StrategyDisorder fragments the handshake like split and sends the
	// fragments of each handshake message in reverse order.
	StrategyDisorder Strategy = "disorder"
	// StrategyFake fragments the handshake and sends a low-TTL fake DTLS
	// ClientHello record right before the first real handshake datagram.
	StrategyFake Strategy = "fake"
	// StrategyJunk fragments the handshake and sends JunkCount random
	// datagrams (default 3) before the first real handshake datagram.
	StrategyJunk Strategy = "junk"
	// StrategyAuto resolves to the platform default: disorder on Windows
	// and Android, split elsewhere.
	StrategyAuto Strategy = "auto"
)

// Defaults for the Smart TUN settings. They were chosen from the Smart TUN
// design notes: a mimicked browser ClientHello (~130-165 bytes) split with a
// 64-byte handshake MTU leaves as three DTLS records; a TTL of 4 lets the
// fake reach the in-path DPI but not the server.
const (
	DefaultStrategy     = StrategyAuto
	DefaultHandshakeMTU = 64
	DefaultFakeTTL      = 4
	DefaultJunkCount    = 0
	// DefaultJunkCountForJunkStrategy is the junk count used by the "junk"
	// strategy when JunkCount is 0.
	DefaultJunkCountForJunkStrategy = 3

	// HandshakeMTU bounds. Below 32 bytes pion/dtls cannot make progress
	// (a record header alone is 13 bytes); above 1200 there is no point
	// because pion's own default is 1200.
	MinHandshakeMTU = 32
	MaxHandshakeMTU = 1200
	// FakeTTL bounds: 1 is the minimum a TTL can be, 64 keeps the fake well
	// short of a typical server distance (so it expires before the server)
	// while still crossing the in-path DPI.
	MinFakeTTL = 1
	MaxFakeTTL = 64
	// MaxJunkCount bounds the junk datagrams sent before one handshake.
	MaxJunkCount = 16
)

// Config is the Smart TUN shaping configuration.
type Config struct {
	Strategy Strategy `json:"strategy"`
	// HandshakeMTU is the DTLS handshake MTU: handshake messages are
	// fragmented into DTLS records no larger than this. 0 means the
	// default (DefaultHandshakeMTU).
	HandshakeMTU int `json:"handshake_mtu"`
	// FakeTTL is the IP TTL of the fake ClientHello record. 0 means the
	// default (DefaultFakeTTL).
	FakeTTL int `json:"fake_ttl"`
	// JunkCount is how many random datagrams are sent before the first
	// handshake datagram. 0 means none, except for the "junk" strategy
	// which then uses DefaultJunkCountForJunkStrategy.
	JunkCount int `json:"junk_count"`
}

// DefaultConfig returns the Smart TUN defaults.
func DefaultConfig() Config {
	return Config{
		Strategy:     DefaultStrategy,
		HandshakeMTU: DefaultHandshakeMTU,
		FakeTTL:      DefaultFakeTTL,
		JunkCount:    DefaultJunkCount,
	}
}

// DefaultConfigForGOOS returns the defaults for a platform: Smart TUN is the
// default connection mode on Windows and Android, where the automatic
// strategy is disorder.
func DefaultConfigForGOOS(goos string) Config {
	c := DefaultConfig()
	switch goos {
	case "windows", "android":
		c.Strategy = StrategyDisorder
	default:
		c.Strategy = StrategySplit
	}
	return c
}

// Normalize fills zero values with defaults, lower-cases the strategy and
// clamps the numeric fields into their valid ranges.
func (c Config) Normalize() Config {
	c.Strategy = Strategy(strings.ToLower(strings.TrimSpace(string(c.Strategy))))
	switch c.Strategy {
	case StrategyOff, StrategySplit, StrategyDisorder, StrategyFake, StrategyJunk, StrategyAuto:
	case "":
		c.Strategy = DefaultStrategy
	default:
		c.Strategy = DefaultStrategy
	}
	if c.HandshakeMTU == 0 {
		c.HandshakeMTU = DefaultHandshakeMTU
	}
	c.HandshakeMTU = clamp(c.HandshakeMTU, MinHandshakeMTU, MaxHandshakeMTU)
	if c.FakeTTL == 0 {
		c.FakeTTL = DefaultFakeTTL
	}
	c.FakeTTL = clamp(c.FakeTTL, MinFakeTTL, MaxFakeTTL)
	if c.JunkCount < 0 {
		c.JunkCount = 0
	}
	c.JunkCount = clamp(c.JunkCount, 0, MaxJunkCount)
	return c
}

// Validate reports whether the configuration is usable. A zero Config is
// valid (Normalize fills it).
func (c Config) Validate() error {
	switch c.Strategy {
	case "", StrategyOff, StrategySplit, StrategyDisorder, StrategyFake, StrategyJunk, StrategyAuto:
	default:
		return fmt.Errorf("smarttun: unknown strategy %q", c.Strategy)
	}
	if c.HandshakeMTU != 0 && (c.HandshakeMTU < MinHandshakeMTU || c.HandshakeMTU > MaxHandshakeMTU) {
		return fmt.Errorf("smarttun: handshake MTU %d out of range %d..%d", c.HandshakeMTU, MinHandshakeMTU, MaxHandshakeMTU)
	}
	if c.FakeTTL != 0 && (c.FakeTTL < MinFakeTTL || c.FakeTTL > MaxFakeTTL) {
		return fmt.Errorf("smarttun: fake TTL %d out of range %d..%d", c.FakeTTL, MinFakeTTL, MaxFakeTTL)
	}
	if c.JunkCount < 0 || c.JunkCount > MaxJunkCount {
		return fmt.Errorf("smarttun: junk count %d out of range 0..%d", c.JunkCount, MaxJunkCount)
	}
	return nil
}

// Effective returns the resolved configuration: normalized, with "auto"
// replaced by the platform strategy. goos is the platform ("windows",
// "android", "linux", ...).
func (c Config) Effective(goos string) Config {
	c = c.Normalize()
	if c.Strategy == StrategyAuto {
		switch goos {
		case "windows", "android":
			c.Strategy = StrategyDisorder
		default:
			c.Strategy = StrategySplit
		}
	}
	return c
}

// Fragments reports whether the strategy fragments the DTLS handshake.
func (c Config) Fragments() bool {
	c = c.Normalize()
	return c.Strategy != StrategyOff
}

// Reorders reports whether fragments of one handshake message are sent in
// reverse order.
func (c Config) Reorders() bool {
	c = c.Normalize()
	return c.Strategy == StrategyDisorder || c.Strategy == StrategyAuto
}

// SendsFake reports whether a low-TTL fake ClientHello is sent before the
// first handshake datagram.
func (c Config) SendsFake() bool {
	return c.Normalize().Strategy == StrategyFake
}

// Junk returns how many random datagrams are sent before the first handshake
// datagram for this strategy.
func (c Config) Junk() int {
	c = c.Normalize()
	if c.Strategy == StrategyOff {
		return 0
	}
	if c.Strategy == StrategyJunk && c.JunkCount == 0 {
		return DefaultJunkCountForJunkStrategy
	}
	return c.JunkCount
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
