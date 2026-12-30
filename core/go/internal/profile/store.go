package profile

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"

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

	// loadErr records why the profile store could not be read (review L7), so
	// diagnostics can report it instead of the store silently looking empty.
	loadErr error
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

// LoadError reports a problem reading the profile store at startup (for
// example a corrupt or unreadable profiles.json). It is cleared by the next
// successful save.
func (s *Store) LoadError() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadErr
}

func (s *Store) loadFromDisk() {
	if s.filePath == "" {
		return
	}
	raw, err := os.ReadFile(s.filePath)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("warning: cannot read profile store %s: %v", s.filePath, err)
			s.loadErr = err
		}
		return
	}
	var data persistedStore
	if err := json.Unmarshal(raw, &data); err != nil {
		// Review L7: a corrupt store must not look like "no profiles" without
		// a trace. Keep the bytes for recovery and report the error.
		backup := fmt.Sprintf("%s.corrupt-%d", s.filePath, time.Now().Unix())
		if rerr := os.Rename(s.filePath, backup); rerr == nil {
			log.Printf("warning: profile store %s is corrupt (%v); moved to %s", s.filePath, err, backup)
		} else {
			log.Printf("warning: profile store %s is corrupt (%v); backup to %s failed: %v", s.filePath, err, backup, rerr)
		}
		s.loadErr = err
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

func (s *Store) saveToDiskLocked() error {
	if s.filePath == "" {
		return nil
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
		return err
	}
	// Review L7: write to a temp file, fsync and rename so a crash or power
	// loss never leaves a half-written profiles.json, and return the error
	// instead of dropping it.
	if err := writeStoreFileAtomic(s.filePath, payload, 0o600); err != nil {
		return err
	}
	s.loadErr = nil
	return nil
}

// writeStoreFileAtomic replaces path with data via a synced temp file and a
// rename in the same directory.
func writeStoreFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".profiles-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	// Best effort: persist the rename itself.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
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
	if err := s.saveToDiskLocked(); err != nil {
		return Summary{}, fmt.Errorf("save profile store: %w", err)
	}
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
	if err := s.saveToDiskLocked(); err != nil {
		return fmt.Errorf("save profile store: %w", err)
	}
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
	if err := s.saveToDiskLocked(); err != nil {
		return fmt.Errorf("save profile store: %w", err)
	}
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
		if err := s.saveToDiskLocked(); err != nil {
			log.Printf("warning: save profile store: %v", err)
		}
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
