package profile

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"

	"github.com/upn-network/upn/core/go/internal/config"
)

var (
	ErrProfileNotFound = errors.New("profile not found")
	ErrProfileActive   = errors.New("cannot delete active profile")
	ErrIdentityChanged = errors.New("profile server identity changed; remove the profile before importing a new identity")
)

// Summary is a non-secret view of a stored profile safe for IPC & UI display.
type Summary struct {
	ProfileID         string   `json:"profile_id"`
	ProfileName       string   `json:"profile_name"`
	ServerEndpoints   []string `json:"server_endpoints"`
	PeerIdentity      string   `json:"peer_identity"`
	AllowedTransports []string `json:"allowed_transports"`
	ExitNodeAllowed   bool     `json:"exit_node_allowed"`
	FingerprintSHA256 string   `json:"fingerprint_sha256"`
	IssuedAt          int64    `json:"issued_at"`
	ExpiresAt         int64    `json:"expires_at"`
	LastConnectedAt   int64    `json:"last_connected_at"`
	Active            bool     `json:"active"`
	ProfileFormat     uint32   `json:"profile_format,omitempty"`
	// DTLSFingerprint is the pinned server DTLS certificate fingerprint
	// ("sha-256:AA:...") of a upn://v2 (WebRTC) profile; empty for v1.
	DTLSFingerprint string `json:"dtls_fingerprint,omitempty"`
}

type entry struct {
	profile         config.CanonicalProfile
	lastConnectedAt int64
}

type persistedEntry struct {
	Profile         config.CanonicalProfile `json:"profile"`
	LastConnectedAt int64                   `json:"last_connected_at"`
}

type persistedStore struct {
	ActiveID string           `json:"active_id"`
	Entries  []persistedEntry `json:"entries"`
}

type Store struct {
	mu       sync.RWMutex
	profiles map[string]*entry
	activeID string
	filePath string
}

func defaultStorePath() string {
	if runtime.GOOS == "windows" {
		if local := os.Getenv("LOCALAPPDATA"); local != "" {
			return filepath.Join(local, "UPN", "profiles.json")
		}
		return filepath.Join(os.TempDir(), "upn-profiles.json")
	}
	if os.Geteuid() == 0 {
		return "/etc/upn/profiles.json"
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "upn", "profiles.json")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".config", "upn", "profiles.json")
	}
	return "/tmp/upn-profiles.json"
}

func NewStore() *Store {
	s := &Store{
		profiles: make(map[string]*entry),
		filePath: defaultStorePath(),
	}
	s.loadFromDisk()
	return s
}

func (s *Store) loadFromDisk() {
	if s.filePath == "" {
		return
	}
	raw, err := os.ReadFile(s.filePath)
	if err != nil {
		return
	}
	var data persistedStore
	if err := json.Unmarshal(raw, &data); err != nil {
		return
	}
	for _, pe := range data.Entries {
		if pe.Profile.ProfileID == "" {
			continue
		}
		p := pe.Profile
		s.profiles[p.ProfileID] = &entry{
			profile:         p,
			lastConnectedAt: pe.LastConnectedAt,
		}
	}
	if data.ActiveID != "" {
		if _, ok := s.profiles[data.ActiveID]; ok {
			s.activeID = data.ActiveID
		}
	}
	if s.activeID == "" {
		for id := range s.profiles {
			s.activeID = id
			break
		}
	}
}

func (s *Store) saveToDiskLocked() {
	if s.filePath == "" {
		return
	}
	entries := make([]persistedEntry, 0, len(s.profiles))
	for _, e := range s.profiles {
		entries = append(entries, persistedEntry{
			Profile:         e.profile,
			LastConnectedAt: e.lastConnectedAt,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Profile.IssuedAt != entries[j].Profile.IssuedAt {
			return entries[i].Profile.IssuedAt < entries[j].Profile.IssuedAt
		}
		return entries[i].Profile.ProfileID < entries[j].Profile.ProfileID
	})
	payload, err := json.MarshalIndent(persistedStore{
		ActiveID: s.activeID,
		Entries:  entries,
	}, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(s.filePath), 0o700); err != nil {
		return
	}
	_ = os.WriteFile(s.filePath, payload, 0o600)
}

func (s *Store) Import(p config.CanonicalProfile) (Summary, error) {
	if err := config.ValidateProfile(&p); err != nil {
		return Summary{}, err
	}
	fp, err := config.ComputeFingerprint(p)
	if err != nil {
		return Summary{}, err
	}
	p.Metadata.FingerprintSHA256 = fp

	s.mu.Lock()
	defer s.mu.Unlock()
	if p.WebRTC != nil {
		// The server Ed25519 identity is pinned per profile id: re-importing
		// the same id with a different key requires removing it first.
		if prev, ok := s.profiles[p.ProfileID]; ok && prev.profile.WebRTC != nil &&
			prev.profile.WebRTC.ServerIdentityEd25519 != p.WebRTC.ServerIdentityEd25519 {
			return Summary{}, ErrIdentityChanged
		}
	}
	s.profiles[p.ProfileID] = &entry{profile: p}
	if s.activeID == "" {
		s.activeID = p.ProfileID
	}
	s.saveToDiskLocked()
	return s.toSummary(s.profiles[p.ProfileID]), nil
}

func (s *Store) List() []Summary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Summary, 0, len(s.profiles))
	for _, e := range s.profiles {
		out = append(out, s.toSummary(e))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IssuedAt != out[j].IssuedAt {
			return out[i].IssuedAt < out[j].IssuedAt
		}
		return out[i].ProfileID < out[j].ProfileID
	})
	return out
}

func (s *Store) Select(profileID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.profiles[profileID]; !ok {
		return ErrProfileNotFound
	}
	s.activeID = profileID
	s.saveToDiskLocked()
	return nil
}

func (s *Store) Remove(profileID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.profiles[profileID]; !ok {
		return ErrProfileNotFound
	}
	if s.activeID == profileID {
		s.activeID = ""
		for id := range s.profiles {
			if id != profileID {
				s.activeID = id
				break
			}
		}
	}
	delete(s.profiles, profileID)
	s.saveToDiskLocked()
	return nil
}

func (s *Store) GetActive() (config.CanonicalProfile, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.activeID == "" {
		return config.CanonicalProfile{}, false
	}
	e, ok := s.profiles[s.activeID]
	if !ok {
		return config.CanonicalProfile{}, false
	}
	return e.profile, true
}

func (s *Store) MarkConnected(profileID string, ts int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.profiles[profileID]; ok {
		e.lastConnectedAt = ts
		s.saveToDiskLocked()
	}
}

func (s *Store) toSummary(e *entry) Summary {
	sum := Summary{
		ProfileID:         e.profile.ProfileID,
		ProfileName:       e.profile.ProfileName,
		ServerEndpoints:   e.profile.ServerEndpoints,
		PeerIdentity:      e.profile.PeerIdentity,
		AllowedTransports: e.profile.AllowedTransports,
		ExitNodeAllowed:   e.profile.ExitNodeAllowed,
		FingerprintSHA256: e.profile.Metadata.FingerprintSHA256,
		IssuedAt:          e.profile.IssuedAt,
		ExpiresAt:         e.profile.ExpiresAt,
		LastConnectedAt:   e.lastConnectedAt,
		Active:            e.profile.ProfileID == s.activeID,
		ProfileFormat:     e.profile.ProfileFormat,
	}
	if e.profile.WebRTC != nil && len(e.profile.WebRTC.Endpoints) > 0 {
		sum.DTLSFingerprint = e.profile.WebRTC.Endpoints[0].DTLSFingerprint
	}
	return sum
}
