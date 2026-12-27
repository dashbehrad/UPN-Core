package profile

import (
	"errors"
	"sync"

	"github.com/upn-network/upn/core/go/internal/config"
)

var (
	ErrProfileNotFound = errors.New("profile not found")
	ErrProfileActive   = errors.New("cannot delete active profile")
)

// Summary is a non-secret view of a stored profile safe for IPC & UI display.
type Summary struct {
	ProfileID          string   `json:"profile_id"`
	ProfileName        string   `json:"profile_name"`
	ServerEndpoints    []string `json:"server_endpoints"`
	PeerIdentity       string   `json:"peer_identity"`
	AllowedTransports  []string `json:"allowed_transports"`
	ExitNodeAllowed    bool     `json:"exit_node_allowed"`
	FingerprintSHA256  string   `json:"fingerprint_sha256"`
	IssuedAt           int64    `json:"issued_at"`
	ExpiresAt          int64    `json:"expires_at"`
	LastConnectedAt    int64    `json:"last_connected_at"`
	Active             bool     `json:"active"`
}

type entry struct {
	profile         config.CanonicalProfile
	lastConnectedAt int64
}

type Store struct {
	mu       sync.RWMutex
	profiles map[string]*entry
	activeID string
}

func NewStore() *Store {
	return &Store{
		profiles: make(map[string]*entry),
	}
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
	s.profiles[p.ProfileID] = &entry{profile: p}
	if s.activeID == "" {
		s.activeID = p.ProfileID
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
	return out
}

func (s *Store) Select(profileID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.profiles[profileID]; !ok {
		return ErrProfileNotFound
	}
	s.activeID = profileID
	return nil
}

func (s *Store) Remove(profileID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.profiles[profileID]; !ok {
		return ErrProfileNotFound
	}
	if s.activeID == profileID {
		return ErrProfileActive
	}
	delete(s.profiles, profileID)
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
	}
}

func (s *Store) toSummary(e *entry) Summary {
	return Summary{
		ProfileID:         e.profile.ProfileID,
		ProfileName:       e.profile.ProfileName,
		ServerEndpoints:   append([]string{}, e.profile.ServerEndpoints...),
		PeerIdentity:      e.profile.PeerIdentity,
		AllowedTransports: append([]string{}, e.profile.AllowedTransports...),
		ExitNodeAllowed:   e.profile.ExitNodeAllowed,
		FingerprintSHA256: e.profile.Metadata.FingerprintSHA256,
		IssuedAt:          e.profile.IssuedAt,
		ExpiresAt:         e.profile.ExpiresAt,
		LastConnectedAt:   e.lastConnectedAt,
		Active:            e.profile.ProfileID == s.activeID,
	}
}
