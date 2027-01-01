// Package netmemory remembers, per network, which server endpoint works and
// how fast it answers, so a client tries the endpoint that won on this network
// first (inspired by the carrier-memory idea of Alan-RIP-Dpi-Windows; see
// NOTICE: ideas only, this is an independent implementation).
//
// The memory is a small JSON file: one bucket per network key (see
// CurrentNetwork and MobileKey), each holding a per-endpoint candidate record
// (successes, failures, consecutive failures, EMA latency, cooldown expiry)
// and the last endpoint that won. It never stores traffic, addresses or
// credentials; endpoint keys are "addr:port" strings from the profile.
//
// Ordering is automatic unless an endpoint lock is set: the last winner comes
// first, then endpoints that are not cooling down by success rate (highest
// first) and EMA latency (lowest first), then cooling endpoints by the soonest
// cooldown expiry. A lock ("8443" or "203.0.113.5:8443") is strict: the
// transport only tries the matching endpoint. A lock that matches nothing in
// the current profile is logged and ignored (automatic ordering), so a stale
// lock cannot brick a connection.
package netmemory

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/upn-network/upn/core/go/internal/smarttun"
)

// Environment variables that configure the memory.
const (
	// PathEnv overrides the memory file location (DefaultPath).
	PathEnv = "UPN_NETMEMORY_PATH"
	// LockEnv sets the endpoint lock at start-up (the controller's
	// set_endpoint_lock and the Android Endpoint lock field override it).
	LockEnv = "UPN_ENDPOINT_LOCK"
	// OffEnv disables endpoint memory entirely when set to 0, off, false or
	// no (Disabled).
	OffEnv = "UPN_NETMEMORY"
)

// Tuning constants of the memory and of the adaptive transport timings.
const (
	// EmaAlpha is the weight of the newest latency sample in the EMA.
	EmaAlpha = 0.30
	// BaseCooldown is how long a failing endpoint is deprioritised after one
	// failure; every consecutive failure doubles it up to MaxCooldown.
	BaseCooldown = 15 * time.Second
	// MaxCooldown caps the cooldown of a repeatedly failing endpoint.
	MaxCooldown = 2 * time.Minute
	// DefaultStagger is the endpoint stagger when no latency is known.
	DefaultStagger = 2 * time.Second
	// MinStagger and MaxStagger bound the adaptive stagger (2x EMA).
	MinStagger = 700 * time.Millisecond
	MaxStagger = 2500 * time.Millisecond
	// MinAttemptTimeout is the shortest per-attempt timeout adaptive timeout
	// selection will pick for a known endpoint.
	MinAttemptTimeout = 6 * time.Second
)

const (
	memoryVersion = 1
	maxNetworks   = 32
	maxLockLength = 64
	// unknownRate is the sorting success rate of an endpoint with no history:
	// it is tried after endpoints that have succeeded on this network and
	// before endpoints that have failed.
	unknownRate = 0.5
)

// Candidate is the persisted record of one endpoint on one network.
type Candidate struct {
	OK            int     `json:"ok"`
	Fail          int     `json:"fail"`
	Streak        int     `json:"streak,omitempty"`
	EmaMs         float64 `json:"ema_ms,omitempty"`
	CooldownUntil int64   `json:"cooldown_until,omitempty"` // unix seconds
	LastOK        int64   `json:"last_ok,omitempty"`        // unix seconds
}

// networkState is the persisted record of one network.
type networkState struct {
	UpdatedAt  int64                 `json:"updated_at,omitempty"`
	LastWinner string                `json:"last_winner,omitempty"`
	Candidates map[string]*Candidate `json:"candidates,omitempty"`
}

// SmartTunSettings is the Smart TUN configuration persisted next to the
// endpoint lock (strategy, handshake MTU, fake TTL, junk count) so the daemon
// keeps it across restarts. It is smarttun.Config: the JSON field names are
// the ones the IPC get_smarttun/set_smarttun operations use.
type SmartTunSettings = smarttun.Config

// ModeSmartTun is the wire name of the Smart TUN connection mode. Stored mode
// "desync" (UPN 2.0 before Smart TUN) is migrated to it wherever it is read.
const ModeSmartTun = "smart_tun"

// memoryFile is the on-disk layout. The top-level Candidates/LastWinner
// fields only exist so an older single-network file still loads (they are
// merged into the default network and never written again).
type memoryFile struct {
	Version   int    `json:"version"`
	UpdatedAt int64  `json:"updated_at,omitempty"`
	Lock      string `json:"lock,omitempty"`
	// ClientHello is the user's DTLS ClientHello mimicry profile ("auto",
	// "chrome", "firefox", "off"), stored next to the endpoint lock so the
	// daemon keeps it across restarts. Empty means "auto".
	ClientHello string `json:"clienthello,omitempty"`
	// Mode is the connection mode the user last chose ("system_proxy", "tun"
	// or "smart_tun"). Empty means the platform default.
	Mode string `json:"mode,omitempty"`
	// SmartTun is the Smart TUN configuration. Nil means the defaults.
	SmartTun   *SmartTunSettings        `json:"smart_tun,omitempty"`
	LastWinner string                   `json:"last_winner,omitempty"`
	Candidates map[string]*Candidate    `json:"candidates,omitempty"`
	Networks   map[string]*networkState `json:"networks,omitempty"`
}

// CandidateSummary is one endpoint in Summary.Candidates (the get_stats /
// get_endpoint_memory shape, shared with the Rust and Android clients).
type CandidateSummary struct {
	Candidate   string  `json:"candidate"`
	OK          int     `json:"ok"`
	Fail        int     `json:"fail"`
	SuccessRate float64 `json:"success_rate"`
	EmaMs       float64 `json:"ema_ms,omitempty"`
	Cooling     bool    `json:"cooling,omitempty"`
	CooldownMs  int64   `json:"cooldown_ms,omitempty"`
	LastOK      int64   `json:"last_ok,omitempty"`
	Order       int     `json:"order"`
}

// Summary is the learned state of one network.
type Summary struct {
	Network     string             `json:"network"`
	LastWinner  string             `json:"last_winner,omitempty"`
	Lock        string             `json:"lock,omitempty"`
	ClientHello string             `json:"clienthello,omitempty"`
	Candidates  []CandidateSummary `json:"candidates"`
}

// Memory is the endpoint memory. A nil *Memory is valid: every method is a
// no-op or returns the default, so callers never need a nil check.
type Memory struct {
	mu          sync.Mutex
	path        string
	lock        string
	clientHello string
	mode        string
	smartTunCfg *SmartTunSettings
	networks    map[string]*networkState
	now         func() time.Time
}

// Disabled reports whether endpoint memory is turned off through OffEnv.
func Disabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(OffEnv))) {
	case "0", "off", "false", "no":
		return true
	}
	return false
}

// Open loads the memory file at path (an empty path keeps the memory in RAM
// only). A missing or unreadable file starts an empty memory; it never fails,
// because a damaged learning file must not stop a connection.
func Open(path string) *Memory {
	m := &Memory{
		path:     strings.TrimSpace(path),
		networks: make(map[string]*networkState),
		now:      time.Now,
	}
	if m.path == "" {
		return m
	}
	b, err := os.ReadFile(m.path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("netmemory: reading %s: %v", m.path, err)
		}
		return m
	}
	var f memoryFile
	if err := json.Unmarshal(b, &f); err != nil {
		log.Printf("netmemory: ignoring unreadable %s: %v", m.path, err)
		return m
	}
	for k, n := range f.Networks {
		if n != nil {
			m.networks[k] = n
		}
	}
	if f.Lock != "" {
		m.lock = f.Lock
	}
	m.clientHello = f.ClientHello
	m.mode = NormalizeStoredMode(f.Mode)
	if f.SmartTun != nil {
		cfg := *f.SmartTun
		m.smartTunCfg = &cfg
	}
	if len(f.Candidates) > 0 {
		def := m.networkLocked(DefaultNetworkKey)
		for k, c := range f.Candidates {
			if c != nil && def.Candidates[k] == nil {
				def.Candidates[k] = c
			}
		}
		if f.LastWinner != "" {
			def.LastWinner = f.LastWinner
		}
	}
	return m
}

func (m *Memory) nowTime() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

func networkName(network string) string {
	n := strings.TrimSpace(network)
	if n == "" {
		return DefaultNetworkKey
	}
	return n
}

func (m *Memory) networkLocked(network string) *networkState {
	key := networkName(network)
	n := m.networks[key]
	if n == nil {
		n = &networkState{Candidates: make(map[string]*Candidate)}
		m.networks[key] = n
	}
	if n.Candidates == nil {
		n.Candidates = make(map[string]*Candidate)
	}
	return n
}

func successRate(c *Candidate) float64 {
	total := c.OK + c.Fail
	if total <= 0 {
		return 0
	}
	return float64(c.OK) / float64(total)
}

// RecordSuccess records a successful attempt on network against candidate
// (an endpoint key, "addr:port") and folds latency into its EMA. A zero
// latency is recorded as the 0.5 ms floor so it still counts as a sample.
func (m *Memory) RecordSuccess(network, candidate string, latency time.Duration) {
	if m == nil {
		return
	}
	candidate = strings.TrimSpace(candidate)
	if candidate == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowTime()
	n := m.networkLocked(network)
	c := n.Candidates[candidate]
	if c == nil {
		c = &Candidate{}
		n.Candidates[candidate] = c
	}
	ms := float64(latency) / float64(time.Millisecond)
	if ms < 0.5 {
		ms = 0.5
	}
	if c.EmaMs <= 0 {
		c.EmaMs = ms
	} else {
		c.EmaMs = EmaAlpha*ms + (1-EmaAlpha)*c.EmaMs
	}
	c.OK++
	c.Streak = 0
	c.CooldownUntil = 0
	c.LastOK = now.Unix()
	n.LastWinner = candidate
	n.UpdatedAt = now.Unix()
	m.saveLocked()
}

// RecordFailure records a failed attempt on network against candidate. Every
// consecutive failure doubles the cooldown (BaseCooldown, capped at
// MaxCooldown): the endpoint stays in the profile but is tried after the
// others until the cooldown expires.
func (m *Memory) RecordFailure(network, candidate string) {
	if m == nil {
		return
	}
	candidate = strings.TrimSpace(candidate)
	if candidate == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowTime()
	n := m.networkLocked(network)
	c := n.Candidates[candidate]
	if c == nil {
		c = &Candidate{}
		n.Candidates[candidate] = c
	}
	c.Fail++
	c.Streak++
	cd := BaseCooldown
	for i := 1; i < c.Streak && cd < MaxCooldown; i++ {
		cd *= 2
	}
	if cd > MaxCooldown {
		cd = MaxCooldown
	}
	c.CooldownUntil = now.Add(cd).Unix()
	if n.LastWinner == candidate {
		n.LastWinner = ""
	}
	n.UpdatedAt = now.Unix()
	m.saveLocked()
}

// Order returns candidates in the order they should be tried on network. When
// lock (or the persisted lock when lock is empty) matches an endpoint of the
// list, only the matching endpoint(s) are returned: the lock is strict and
// never falls back to another endpoint. A lock that matches nothing is logged
// and ignored.
func (m *Memory) Order(network string, candidates []string, lock string) []string {
	if len(candidates) == 0 {
		return nil
	}
	if m == nil {
		return append([]string(nil), candidates...)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	effective := strings.TrimSpace(lock)
	if effective == "" {
		effective = m.lock
	}
	if effective != "" {
		matched := make([]string, 0, 1)
		for _, c := range candidates {
			if MatchLock(effective, c) {
				matched = append(matched, c)
			}
		}
		if len(matched) > 0 {
			return matched
		}
		log.Printf("netmemory: endpoint lock %q does not match any endpoint of this profile; using automatic ordering", effective)
	}
	return m.orderLocked(network, candidates)
}

func (m *Memory) orderLocked(network string, candidates []string) []string {
	net := m.networks[networkName(network)]
	nowUnix := m.nowTime().Unix()
	type ranked struct {
		key    string
		rate   float64
		ema    float64
		cool   bool
		until  int64
		winner bool
	}
	rows := make([]ranked, 0, len(candidates))
	for _, k := range candidates {
		r := ranked{key: k, rate: unknownRate}
		if net != nil {
			if c := net.Candidates[k]; c != nil {
				r.rate = successRate(c)
				if c.OK+c.Fail == 0 {
					r.rate = unknownRate
				}
				r.ema = c.EmaMs
				r.cool = c.CooldownUntil > nowUnix
				r.until = c.CooldownUntil
			}
			r.winner = net.LastWinner == k && !r.cool
		}
		rows = append(rows, r)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.winner != b.winner {
			return a.winner
		}
		if a.cool != b.cool {
			return !a.cool
		}
		if a.cool {
			return a.until < b.until
		}
		if a.rate != b.rate {
			return a.rate > b.rate
		}
		ae, be := a.ema, b.ema
		if ae <= 0 {
			ae = 1e9
		}
		if be <= 0 {
			be = 1e9
		}
		return ae < be
	})
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.key
	}
	return out
}

// MatchLock reports whether lock selects candidate. A lock is an endpoint key
// ("203.0.113.5:8443"), a port ("8443") or a host ("203.0.113.5").
func MatchLock(lock, candidate string) bool {
	lock = strings.TrimSpace(lock)
	candidate = strings.TrimSpace(candidate)
	if lock == "" || candidate == "" {
		return false
	}
	if strings.EqualFold(lock, candidate) {
		return true
	}
	if allDigits(lock) {
		if _, port, err := splitHostPort(candidate); err == nil {
			return port == lock
		}
		return false
	}
	if host, _, err := splitHostPort(candidate); err == nil {
		return strings.EqualFold(host, lock)
	}
	return false
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func (m *Memory) emaLocked(network, candidate string) float64 {
	net := m.networks[networkName(network)]
	if net == nil {
		return 0
	}
	c := net.Candidates[strings.TrimSpace(candidate)]
	if c == nil {
		return 0
	}
	return c.EmaMs
}

// Stagger returns how long to wait for preferred before starting the next
// endpoint alongside it: 2x its EMA latency, bounded to MinStagger..MaxStagger,
// or DefaultStagger when the endpoint has no latency history.
func (m *Memory) Stagger(network, preferred string) time.Duration {
	if m == nil {
		return DefaultStagger
	}
	m.mu.Lock()
	ema := m.emaLocked(network, preferred)
	m.mu.Unlock()
	if ema <= 0 {
		return DefaultStagger
	}
	d := time.Duration(ema*2*float64(time.Millisecond) + 0.5)
	if d < MinStagger {
		return MinStagger
	}
	if d > MaxStagger {
		return MaxStagger
	}
	return d
}

// AttemptTimeout returns how long one attempt against preferred may take: base
// capped to 4x its EMA latency, never below MinAttemptTimeout. An endpoint
// with no history, or a base that is already shorter, keeps base.
func (m *Memory) AttemptTimeout(network, preferred string, base time.Duration) time.Duration {
	if base <= 0 || m == nil {
		return base
	}
	m.mu.Lock()
	ema := m.emaLocked(network, preferred)
	m.mu.Unlock()
	if ema <= 0 {
		return base
	}
	d := time.Duration(ema*4*float64(time.Millisecond) + 0.5)
	if d < MinAttemptTimeout {
		d = MinAttemptTimeout
	}
	if d < base {
		return d
	}
	return base
}

// Summary returns the learned state of network, candidates in trial order.
func (m *Memory) Summary(network string) Summary {
	netKey := networkName(network)
	out := Summary{Network: netKey, Candidates: []CandidateSummary{}}
	if m == nil {
		return out
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out.Lock = m.lock
	out.ClientHello = m.clientHello
	net := m.networks[netKey]
	if net == nil {
		return out
	}
	out.LastWinner = net.LastWinner
	keys := make([]string, 0, len(net.Candidates))
	for k := range net.Candidates {
		keys = append(keys, k)
	}
	order := m.orderLocked(netKey, keys)
	nowUnix := m.nowTime().Unix()
	for i, k := range order {
		c := net.Candidates[k]
		if c == nil {
			continue
		}
		cs := CandidateSummary{
			Candidate:   k,
			OK:          c.OK,
			Fail:        c.Fail,
			SuccessRate: successRate(c),
			EmaMs:       c.EmaMs,
			LastOK:      c.LastOK,
			Order:       i,
		}
		if c.CooldownUntil > nowUnix {
			cs.Cooling = true
			cs.CooldownMs = (c.CooldownUntil - nowUnix) * 1000
		}
		out.Candidates = append(out.Candidates, cs)
	}
	return out
}

// Forget drops everything learned about network.
func (m *Memory) Forget(network string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.networks[networkName(network)]; !ok {
		return
	}
	delete(m.networks, networkName(network))
	m.saveLocked()
}

// Lock returns the persisted endpoint lock ("" when automatic ordering is in
// effect).
func (m *Memory) Lock() string {
	if m == nil {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lock
}

// SetLock sets (or clears, with "") the persisted endpoint lock.
func (m *Memory) SetLock(lock string) error {
	norm, err := NormalizeLock(lock)
	if err != nil {
		return err
	}
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lock = norm
	m.saveLocked()
	return nil
}

// ClientHello returns the persisted DTLS ClientHello mimicry profile ("" when
// none is stored, which means "auto").
func (m *Memory) ClientHello() string {
	if m == nil {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.clientHello
}

// SetClientHello stores the DTLS ClientHello mimicry profile ("auto",
// "chrome", "firefox", "off"). The value must already be normalised by
// internal/clienthello.
func (m *Memory) SetClientHello(profile string) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clientHello = strings.TrimSpace(profile)
	m.saveLocked()
	return nil
}

// Mode returns the persisted connection mode ("" when none is stored, which
// means the platform default).
func (m *Memory) Mode() string {
	if m == nil {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.mode
}

// SetMode stores the connection mode the user chose. Validation is the
// caller's job: the controller only passes modes it accepts.
func (m *Memory) SetMode(mode string) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mode = strings.TrimSpace(mode)
	m.saveLocked()
	return nil
}

// SmartTun returns the persisted Smart TUN configuration, or nil when none is
// stored (the defaults apply).
func (m *Memory) SmartTun() *SmartTunSettings {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.smartTunCfg == nil {
		return nil
	}
	cfg := *m.smartTunCfg
	return &cfg
}

// SetSmartTun stores the Smart TUN configuration; nil clears it.
func (m *Memory) SetSmartTun(cfg *SmartTunSettings) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if cfg == nil {
		m.smartTunCfg = nil
	} else {
		c := *cfg
		m.smartTunCfg = &c
	}
	m.saveLocked()
	return nil
}

// NormalizeStoredMode maps a connection mode read from an older settings file
// to the current wire name: the standalone Desync mode of UPN 2.0 was replaced
// by Smart TUN, so a stored "desync" becomes "smart_tun". Every other value is
// returned trimmed and unchanged (an unknown value is left for the caller to
// ignore).
func NormalizeStoredMode(mode string) string {
	m := strings.TrimSpace(mode)
	if strings.EqualFold(m, "desync") {
		return ModeSmartTun
	}
	return m
}

// NormalizeLock validates an endpoint lock: empty, "auto" and "none" (any
// case) clear it; a lock may not contain whitespace and may not be longer
// than 64 characters.
func NormalizeLock(lock string) (string, error) {
	s := strings.TrimSpace(lock)
	if s == "" {
		return "", nil
	}
	if strings.EqualFold(s, "auto") || strings.EqualFold(s, "none") {
		return "", nil
	}
	if len(s) > maxLockLength {
		return "", fmt.Errorf("endpoint lock %q is longer than %d characters", s, maxLockLength)
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("endpoint lock %q must not contain whitespace", s)
	}
	return s, nil
}

// pruneLocked keeps the file small: only the maxNetworks most recently used
// networks are persisted.
func (m *Memory) pruneLocked() {
	for len(m.networks) > maxNetworks {
		oldestKey := ""
		var oldest int64
		for k, n := range m.networks {
			if oldestKey == "" || n.UpdatedAt < oldest {
				oldestKey, oldest = k, n.UpdatedAt
			}
		}
		if oldestKey == "" {
			return
		}
		delete(m.networks, oldestKey)
	}
}

// saveLocked writes the memory atomically (temp file + rename) when the
// memory has a path. Errors are logged, never returned: learning is best
// effort and must not break a connection.
func (m *Memory) saveLocked() {
	if m.path == "" {
		return
	}
	m.pruneLocked()
	f := memoryFile{
		Version:     memoryVersion,
		UpdatedAt:   m.nowTime().Unix(),
		Lock:        m.lock,
		ClientHello: m.clientHello,
		Mode:        m.mode,
		SmartTun:    m.smartTunCfg,
		Networks:    m.networks,
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		log.Printf("netmemory: encode: %v", err)
		return
	}
	dir := filepath.Dir(m.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Printf("netmemory: create %s: %v", dir, err)
		return
	}
	tmp, err := os.CreateTemp(dir, ".endpoint-memory-*.tmp")
	if err != nil {
		log.Printf("netmemory: write %s: %v", m.path, err)
		return
	}
	name := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		log.Printf("netmemory: write %s: %v", m.path, err)
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		log.Printf("netmemory: write %s: %v", m.path, err)
		return
	}
	_ = os.Chmod(name, 0o600)
	if err := os.Rename(name, m.path); err != nil {
		_ = os.Remove(name)
		log.Printf("netmemory: save %s: %v", m.path, err)
	}
}

// splitHostPort is net.SplitHostPort with the "missing port" form accepted
// (a bare host returns host and an empty port).
func splitHostPort(s string) (host, port string, err error) {
	if h, p, e := net.SplitHostPort(s); e == nil {
		return h, p, nil
	}
	if !strings.Contains(s, ":") {
		return s, "", nil
	}
	return "", "", errors.New("invalid host:port")
}
