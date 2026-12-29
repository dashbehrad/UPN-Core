// Package webrtc is the M1 spike of the WebRTC-only transport described in
// docs/WEBRTC_IMPLEMENTATION_PLAN.md: Direct-style session setup with no
// signaling protocol, derived ICE credentials carried in the ufrag, and an
// AUTH exchange on the ctrl data channel bound to both DTLS fingerprints.
//
// The spike is loopback-only and in-process: it has no TUN device, no server
// egress, and no proxy integration yet (those are M2+).
package webrtc

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// CredentialWindowSeconds is the length of one credential window (W).
	CredentialWindowSeconds = 60

	credPrefix    = "upn"
	credDomain    = "upn-cred-v2|"
	authDomain    = "upn-auth-v2|"
	ufragHexBytes = 12 // 96 bits -> 24 hex chars, "upn" + 24 = 27 chars
	pwdHexBytes   = 12 // two 12-byte halves -> 24 bytes -> 48 hex chars
)

// CredentialKey derives the per-client credential key K from the auth token.
// The server stores K (not the token) next to the client record; K cannot be
// turned back into the token.
func CredentialKey(authToken string) []byte {
	tok := strings.ToLower(strings.TrimSpace(authToken))
	h := sha256.Sum256([]byte(credDomain + tok))
	return h[:]
}

// Creds holds the four ICE values derived for one client in one window.
type Creds struct {
	ClientID string
	Window   int64
	// ServerUfrag and ServerPwd are the remote credentials the client puts in
	// the description it synthesizes for the server. ServerUfrag is what the
	// server sees in the STUN USERNAME of the first Binding request.
	ServerUfrag string
	ServerPwd   string
	// ClientUfrag and ClientPwd are the client's local ICE credentials. The
	// server derives them to build the client's description synthetically.
	ClientUfrag string
	ClientPwd   string
}

func (c Creds) String() string {
	return fmt.Sprintf("client=%s window=%d srv_ufrag=%s cli_ufrag=%s", c.ClientID, c.Window, c.ServerUfrag, c.ClientUfrag)
}

// WindowFor returns the credential window for a point in time.
func WindowFor(t time.Time) int64 {
	return t.Unix() / CredentialWindowSeconds
}

// CredentialSlots is how many independent ufrag sets a client has per window.
// A client that resumes on a new network opens a new PeerConnection with the
// next slot: a different ufrag means the listener's STUN demux creates a
// fresh session instead of feeding the request to the old one, and the resume
// token carried in AUTH then moves the lease over.
const CredentialSlots = 4

// DeriveCredentials computes the four ICE values for a client and a window
// (slot 0).
func DeriveCredentials(clientID string, key []byte, window int64) Creds {
	return DeriveCredentialsSlot(clientID, key, window, 0)
}

// DeriveCredentialsSlot computes the four ICE values for one of the client's
// CredentialSlots in a window. Slot 0 is identical to DeriveCredentials; other
// slots mix the slot number into every PRF label.
func DeriveCredentialsSlot(clientID string, key []byte, window int64, slot int) Creds {
	if slot < 0 {
		slot = 0
	}
	slotTag := ""
	if slot > 0 {
		slotTag = "#" + strconv.Itoa(slot)
	}
	prf := func(label string) []byte {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(credDomain))
		m.Write([]byte(clientID))
		m.Write([]byte("|"))
		m.Write([]byte(label + slotTag))
		m.Write([]byte("|"))
		m.Write([]byte(strconv.FormatInt(window, 10)))
		return m.Sum(nil)
	}
	ufrag := func(label string) string {
		return credPrefix + hex.EncodeToString(prf(label)[:ufragHexBytes])
	}
	pwd := func(a, b string) string {
		return hex.EncodeToString(prf(a)[:pwdHexBytes]) + hex.EncodeToString(prf(b)[:pwdHexBytes])
	}
	return Creds{
		ClientID:    clientID,
		Window:      window,
		ServerUfrag: ufrag("s-ufrag"),
		ServerPwd:   pwd("s-pwd", "s-pwd2"),
		ClientUfrag: ufrag("c-ufrag"),
		ClientPwd:   pwd("c-pwd", "c-pwd2"),
	}
}

// ValidCredential reports whether an ICE ufrag/pwd pair is acceptable to put
// on the wire (RFC 8445 ice-char set, and pwd at least 22 characters).
func ValidCredential(ufrag, pwd string) bool {
	if len(ufrag) < 4 || len(ufrag) > 256 || len(pwd) < 22 || len(pwd) > 256 {
		return false
	}
	for _, s := range []string{ufrag, pwd} {
		for i := 0; i < len(s); i++ {
			c := s[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '/'
			if !ok {
				return false
			}
		}
	}
	return true
}

// ParseUsername extracts the remote (server) and local (client) ufrags from a
// STUN USERNAME attribute of the form "<remote-ufrag>:<local-ufrag>".
func ParseUsername(username string) (remote, local string, err error) {
	parts := strings.SplitN(username, ":", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", errors.New("webrtc: malformed STUN USERNAME")
	}
	return parts[0], parts[1], nil
}

// record is one client's credential material in the registry.
type record struct {
	clientID string
	key      []byte
	revoked  bool
}

// entry is a resolved ufrag: everything the listener needs to build a
// PeerConnection and later verify AUTH.
type entry struct {
	creds Creds
	key   []byte
}

// Registry maps ICE ufrags to client records for the current and previous
// window. It is the whole "how does the server know which ufrag is valid"
// mechanism: a ufrag is valid if some non-revoked client's key derives it for
// window w or w-1.
type Registry struct {
	mu      sync.RWMutex
	records map[string]record
	byUfrag map[string]entry
	built   int64 // window the map was built for
	clock   func() time.Time
}

// NewRegistry returns an empty registry using the system clock.
func NewRegistry() *Registry {
	return &Registry{
		records: make(map[string]record),
		byUfrag: make(map[string]entry),
		clock:   time.Now,
	}
}

// SetClock replaces the clock (tests only).
func (r *Registry) SetClock(now func() time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clock = now
	r.built = 0
}

// Set adds or replaces a client's credential key. Passing a nil key removes
// the client, which is the revocation path.
func (r *Registry) Set(clientID string, key []byte, revoked bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if key == nil {
		delete(r.records, clientID)
	} else {
		cp := append([]byte(nil), key...)
		r.records[clientID] = record{clientID: clientID, key: cp, revoked: revoked}
	}
	r.built = 0
}

// Revoke marks a client as revoked (keeps its key, so the ufrag stays
// resolvable to "revoked" for logging, but Lookup refuses it).
func (r *Registry) Revoke(clientID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.records[clientID]
	if !ok {
		return
	}
	rec.revoked = true
	r.records[clientID] = rec
	r.built = 0
}

// Clients returns the sorted client ids currently registered.
func (r *Registry) Clients() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.records))
	for id := range r.records {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// rebuildLocked recomputes the ufrag map for windows w and w-1 and every slot.
func (r *Registry) rebuildLocked(w int64) {
	if r.built == w && len(r.byUfrag) > 0 {
		return
	}
	m := make(map[string]entry, len(r.records)*2*CredentialSlots)
	for _, rec := range r.records {
		if rec.revoked {
			continue
		}
		for _, win := range []int64{w, w - 1} {
			for slot := 0; slot < CredentialSlots; slot++ {
				c := DeriveCredentialsSlot(rec.clientID, rec.key, win, slot)
				m[c.ServerUfrag] = entry{creds: c, key: rec.key}
			}
		}
	}
	r.byUfrag = m
	r.built = w
}

// Lookup resolves a server ufrag seen in a STUN request. ok is false for an
// unknown, expired or revoked ufrag.
func (r *Registry) Lookup(ufrag string) (entry, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	w := WindowFor(r.clock())
	r.rebuildLocked(w)
	e, ok := r.byUfrag[ufrag]
	if !ok {
		return entry{}, false
	}
	return e, true
}

// Key returns the credential key for a client id, if registered and not
// revoked.
func (r *Registry) Key(clientID string) ([]byte, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.records[clientID]
	if !ok || rec.revoked {
		return nil, false
	}
	return append([]byte(nil), rec.key...), true
}

// Revoked reports whether a client id is known to be revoked.
func (r *Registry) Revoked(clientID string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.records[clientID]
	return ok && rec.revoked
}

// AuthRequest is the ctrl-channel AUTH message (JSON on the wire).
type AuthRequest struct {
	Type      string `json:"type"` // "auth"
	V         int    `json:"v"`    // 2
	ClientID  string `json:"client_id"`
	SessionID string `json:"session_id"`
	CliFP     string `json:"cli_fp"` // fingerprint of the certificate the client presented
	SrvFP     string `json:"srv_fp"` // fingerprint of the certificate the client saw from the server
	TS        int64  `json:"ts"`     // unix seconds
	MAC       string `json:"mac"`    // hex HMAC-SHA256(K, AuthTranscript(...))
	// ResumeToken is the session_token from a previous AUTH_OK: the server
	// hands the same lease to this session if the token is live (or within the
	// resume grace) and the client id matches. It is a lease hint carried
	// inside DTLS, not part of the MAC: the MAC already binds K and the DTLS
	// certificate fingerprint of this very connection, so a token alone cannot
	// authenticate anything.
	ResumeToken string `json:"resume_token,omitempty"`
}

// AuthTranscript is the exact byte string covered by the AUTH MAC. It binds
// the credential (via K) to the session id and to both DTLS fingerprints, so a
// MAC captured from one session cannot be replayed into another.
func AuthTranscript(clientID, sessionID, cliFP, srvFP string, ts int64) []byte {
	return []byte(authDomain + clientID + "|" + sessionID + "|" + NormalizeFingerprint(cliFP) + "|" +
		NormalizeFingerprint(srvFP) + "|" + strconv.FormatInt(ts, 10))
}

// AuthMAC computes the AUTH MAC with the client's credential key.
func AuthMAC(key []byte, clientID, sessionID, cliFP, srvFP string, ts int64) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(AuthTranscript(clientID, sessionID, cliFP, srvFP, ts))
	return m.Sum(nil)
}

// AuthSkewSeconds is the allowed clock skew for the AUTH timestamp.
const AuthSkewSeconds = 60

// VerifyAuth checks an AUTH request against the client's key and the two
// fingerprints observed on the DTLS connection. It returns nil only if every
// check passes.
func VerifyAuth(key []byte, req *AuthRequest, actualCliFP, actualSrvFP string, now time.Time) error {
	if req.Type != "auth" || req.V != 2 {
		return errors.New("webrtc: bad auth message type or version")
	}
	if req.ClientID == "" || req.SessionID == "" {
		return errors.New("webrtc: auth missing client or session id")
	}
	if len(key) == 0 {
		return errors.New("webrtc: no credential key for client")
	}
	skew := now.Unix() - req.TS
	if skew > AuthSkewSeconds || skew < -AuthSkewSeconds {
		return fmt.Errorf("webrtc: auth timestamp outside skew (%ds)", skew)
	}
	if NormalizeFingerprint(req.CliFP) != NormalizeFingerprint(actualCliFP) {
		return errors.New("webrtc: client DTLS fingerprint mismatch")
	}
	if NormalizeFingerprint(req.SrvFP) != NormalizeFingerprint(actualSrvFP) {
		return errors.New("webrtc: server DTLS fingerprint mismatch")
	}
	want := AuthMAC(key, req.ClientID, req.SessionID, req.CliFP, req.SrvFP, req.TS)
	got, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(req.MAC)))
	if err != nil || !hmac.Equal(want, got) {
		return errors.New("webrtc: auth MAC mismatch")
	}
	return nil
}

// Fingerprint formats a DER certificate as "sha-256 AA:BB:...".
func Fingerprint(certDER []byte) string {
	sum := sha256.Sum256(certDER)
	var b strings.Builder
	b.WriteString("sha-256 ")
	for i, v := range sum {
		if i > 0 {
			b.WriteByte(':')
		}
		fmt.Fprintf(&b, "%02X", v)
	}
	return b.String()
}

// NormalizeFingerprint makes fingerprints comparable regardless of case and
// spacing: "sha-256 AA:bb" -> "sha-256 AA:BB".
func NormalizeFingerprint(fp string) string {
	fp = strings.TrimSpace(fp)
	lower := strings.ToLower(fp)
	lower = strings.TrimPrefix(lower, "sha-256 ")
	lower = strings.TrimPrefix(lower, "sha-256:")
	return "sha-256 " + strings.ToUpper(strings.TrimSpace(lower))
}
