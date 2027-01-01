package desync

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Mode selects what the sender does with a TLS ClientHello. The values are
// the strings stored in the settings and sent over IPC.
type Mode string

const (
	// ModeAuto sends the fake ClientHello when the platform fake path is
	// available and works, and falls back to disorder with the configured
	// split mode otherwise.
	ModeAuto Mode = "auto"
	// ModeSplit cuts the ClientHello as Config.SplitMode says and writes the
	// segments separately, without any TTL trick.
	ModeSplit Mode = "split"
	// ModeDisorder cuts the ClientHello as Config.SplitMode says and sends
	// every other segment with TTL 1, restoring the default TTL right after,
	// so the kernel retransmits those segments after the later ones.
	ModeDisorder Mode = "disorder"
	// ModeFake sends a fake ClientHello for Config.FakeSNI in place of the
	// first segment with a low TTL, restores the real bytes into the same
	// memory, and sends the rest of the real hello.
	ModeFake Mode = "fake"
	// ModeOff writes the ClientHello untouched.
	ModeOff Mode = "off"
)

const (
	// DefaultSplitMode is the split mode of a zero Config: cut at every byte
	// of the SNI host name.
	DefaultSplitMode = "sni"
	// DefaultFakeSNI is the SNI of the fake ClientHello of a zero Config.
	DefaultFakeSNI = "www.google.com"
	// DefaultTTL is the TTL used for the fake prefix and for lazy segments of
	// a zero Config. It is deliberately low: a fake ClientHello must never
	// reach the real destination, and until hop counting exists a TTL of 3 is
	// dropped by the routers of any path longer than three hops, while the
	// retransmitted real segments still travel the full path.
	DefaultTTL uint8 = 3
	// DefaultChunkSize is the chunk size of the "chunk" split mode without a
	// ":N" suffix.
	DefaultChunkSize = 35
	// MaxChunkSize is the largest chunk size "chunk:N" accepts.
	MaxChunkSize = 255
	// DefaultDNS is the IPv4 resolver handed to the OS TUN adapter in Desync
	// mode when Config.DNS is empty. Queries reach the user-space stack as UDP
	// to this address and are relayed to it over a plain UDP socket. Cloudflare
	// (1.1.1.1) is the default because Quad9 (9.9.9.9) is unreliable on some
	// Iranian networks; any IPv4 resolver (e.g. 8.8.8.8) can be set instead.
	DefaultDNS = "1.1.1.1"
)

// Errors returned by Config.Validate and Plan.
var (
	// ErrUnknownMode is returned for a Mode that is not one of ModeAuto,
	// ModeSplit, ModeDisorder, ModeFake or ModeOff.
	ErrUnknownMode = errors.New("desync: unknown mode")
	// ErrUnsupportedSplitMode is returned for a split mode that is not one of
	// sni, random, chunk, chunk:N (N 1..255), first-byte or none.
	ErrUnsupportedSplitMode = errors.New("desync: unsupported split mode")
	// ErrInvalidTTL is returned for a TTL outside 1..255.
	ErrInvalidTTL = errors.New("desync: TTL must be between 1 and 255")
	// ErrInvalidFakeSNI is returned for an empty, IP-literal or otherwise
	// unusable fake SNI.
	ErrInvalidFakeSNI = errors.New("desync: invalid fake SNI")
	// ErrInvalidDNS is returned for a DNS value that is not an IPv4 address
	// literal.
	ErrInvalidDNS = errors.New("desync: invalid DNS address")
)

// Config is the Desync configuration. The zero value is not valid on its own:
// Normalize fills its empty fields with the defaults.
type Config struct {
	// Mode is what happens to the ClientHello. Default: ModeAuto.
	Mode Mode `json:"mode"`
	// SplitMode is where the ClientHello is cut: "sni", "random", "chunk",
	// "chunk:N" (N 1..255), "first-byte" or "none". Default: "sni".
	SplitMode string `json:"split_mode"`
	// FakeSNI is the server name of the fake ClientHello sent in fake and
	// auto mode. Default: "www.google.com".
	FakeSNI string `json:"fake_sni"`
	// TTL is the TTL of the fake prefix and of lazy segments. Default: 3.
	// Keep it below the hop count to the destination: a fake that reaches
	// the server is a second ClientHello the server will reject.
	TTL uint8 `json:"ttl"`
	// DNS is the IPv4 resolver handed to the OS TUN adapter in Desync mode.
	// Default: "1.1.1.1".
	DNS string `json:"dns,omitempty"`
}

// DefaultConfig returns the configuration of a zero Config: auto mode, split
// at the SNI bytes, fake SNI www.google.com, TTL 3, DNS 1.1.1.1.
func DefaultConfig() Config {
	return Config{
		Mode:      ModeAuto,
		SplitMode: DefaultSplitMode,
		FakeSNI:   DefaultFakeSNI,
		TTL:       DefaultTTL,
		DNS:       DefaultDNS,
	}
}

// DefaultConfigForGOOS returns the default configuration for a platform. The
// Windows fake-prefix path is not verified on a real machine yet, so Windows
// defaults to the safe disorder strategy (split at the SNI bytes, every other
// segment with TTL 1); every other platform keeps DefaultConfig (auto). The
// caller passes runtime.GOOS, or "android" from the mobile bridge.
func DefaultConfigForGOOS(goos string) Config {
	cfg := DefaultConfig()
	if goos == "windows" {
		cfg.Mode = ModeDisorder
	}
	return cfg
}

// Normalize returns c with its empty fields replaced by their defaults: an
// empty Mode is ModeAuto, an empty SplitMode is "sni", an empty FakeSNI is
// "www.google.com", a zero TTL is 3 and an empty DNS is "1.1.1.1". Mode and
// SplitMode are trimmed and lower-cased, and FakeSNI and DNS are trimmed.
// Values that are set are left as they are, so Validate can still reject
// them.
func (c Config) Normalize() Config {
	c.Mode = Mode(strings.ToLower(strings.TrimSpace(string(c.Mode))))
	if c.Mode == "" {
		c.Mode = ModeAuto
	}
	c.SplitMode = strings.ToLower(strings.TrimSpace(c.SplitMode))
	if c.SplitMode == "" {
		c.SplitMode = DefaultSplitMode
	}
	c.FakeSNI = strings.TrimSpace(c.FakeSNI)
	if c.FakeSNI == "" {
		c.FakeSNI = DefaultFakeSNI
	}
	if c.TTL == 0 {
		c.TTL = DefaultTTL
	}
	c.DNS = strings.TrimSpace(c.DNS)
	if c.DNS == "" {
		c.DNS = DefaultDNS
	}
	return c
}

// Validate checks c as it is, without filling defaults: the mode must be one
// of the five modes, the TTL must be 1..255, the split mode must be valid, the
// DNS must be an IPv4 address literal and the fake SNI must be a usable host
// name (required in fake and auto mode). A configuration read from settings
// or IPC should be normalized first: cfg.Normalize().Validate().
func (c Config) Validate() error {
	switch c.Mode {
	case ModeAuto, ModeSplit, ModeDisorder, ModeFake, ModeOff:
	default:
		return fmt.Errorf("%w: %q", ErrUnknownMode, string(c.Mode))
	}
	if c.TTL == 0 {
		return fmt.Errorf("%w: 0", ErrInvalidTTL)
	}
	if _, err := parseSplitMode(c.SplitMode); err != nil {
		return err
	}
	if err := validateDNS(c.DNS); err != nil {
		return err
	}
	switch c.Mode {
	case ModeFake, ModeAuto:
		if err := validateFakeSNI(c.FakeSNI); err != nil {
			return err
		}
	default:
		if c.FakeSNI != "" {
			if err := validateFakeSNI(c.FakeSNI); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateFakeSNI checks a server name for the fake ClientHello. crypto/tls
// leaves the SNI out of a ClientHello for an IP literal, so such a name
// cannot be used, and an empty name or one with spaces or control characters
// is no host name either.
func validateFakeSNI(sni string) error {
	if sni == "" {
		return fmt.Errorf("%w: empty", ErrInvalidFakeSNI)
	}
	if _, err := netip.ParseAddr(sni); err == nil {
		return fmt.Errorf("%w: %q is an IP address", ErrInvalidFakeSNI, sni)
	}
	if len(sni) > 253 {
		return fmt.Errorf("%w: %q is longer than 253 bytes", ErrInvalidFakeSNI, sni)
	}
	for i := 0; i < len(sni); i++ {
		if b := sni[i]; b <= 0x20 || b >= 0x7f {
			return fmt.Errorf("%w: %q contains a space or control character", ErrInvalidFakeSNI, sni)
		}
	}
	return nil
}

// validateDNS checks that dns is a plain IPv4 address literal: the adapter
// resolver is an IPv4 address and nothing else (no host name, no port, no
// IPv6, no zone, no prefix length).
func validateDNS(dns string) error {
	addr, err := netip.ParseAddr(dns)
	if err != nil || !addr.Is4() || addr.Zone() != "" {
		return fmt.Errorf("%w: %q is not an IPv4 address", ErrInvalidDNS, dns)
	}
	return nil
}

// splitKind is the parsed form of a split mode.
type splitKind int

const (
	splitKindSNI splitKind = iota
	splitKindRandom
	splitKindChunk
	splitKindFirstByte
	splitKindNone
)

// splitSpec is a parsed split mode.
type splitSpec struct {
	kind splitKind
	size int // chunk size, for splitKindChunk only
}

// parseSplitMode parses "sni", "random", "chunk", "chunk:N", "first-byte" and
// "none". Anything else, including the empty string, is an error wrapping
// ErrUnsupportedSplitMode.
func parseSplitMode(s string) (splitSpec, error) {
	switch s {
	case "sni":
		return splitSpec{kind: splitKindSNI}, nil
	case "random":
		return splitSpec{kind: splitKindRandom}, nil
	case "chunk":
		return splitSpec{kind: splitKindChunk, size: DefaultChunkSize}, nil
	case "first-byte":
		return splitSpec{kind: splitKindFirstByte}, nil
	case "none":
		return splitSpec{kind: splitKindNone}, nil
	}
	if rest, ok := strings.CutPrefix(s, "chunk:"); ok {
		n, err := strconv.Atoi(rest)
		if err != nil || n < 1 || n > MaxChunkSize {
			return splitSpec{}, fmt.Errorf("%w: %q (chunk size must be 1..%d)", ErrUnsupportedSplitMode, s, MaxChunkSize)
		}
		return splitSpec{kind: splitKindChunk, size: n}, nil
	}
	return splitSpec{}, fmt.Errorf("%w: %q", ErrUnsupportedSplitMode, s)
}
