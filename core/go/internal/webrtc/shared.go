package webrtc

import (
	"log"
	"sync"
	"sync/atomic"
	"time"
)

// defaultMaxSessionsPerClient is the per-client session cap used when
// ListenerConfig.MaxSessionsPerClient is 0: one client may hold its current
// session plus a few half-open retries, but a single credential cannot fill
// the server's whole MaxSessions budget (review H3).
const defaultMaxSessionsPerClient = 4

// SharedState is the state one server shares across all of its UDP listeners
// (webrtc_port plus the alternate ports): the resume-token table, the
// per-client session index and the per-client session cap. A session created
// on one port can therefore be resumed on another, and revoking a client
// closes its sessions on every port (review H3, H4, M6).
//
// A Listener creates its own SharedState when ListenerConfig.Shared is nil,
// so single-listener setups and tests need no extra wiring.
type SharedState struct {
	mu           sync.Mutex
	tokens       map[[16]byte]*tokenEntry
	byClient     map[string][]*ServerSession // live sessions per client, oldest first
	maxPerClient int

	resumeHits     atomic.Uint64
	resumeMisses   atomic.Uint64
	resumeExpired  atomic.Uint64
	perClientEvict atomic.Uint64
}

// NewSharedState returns a SharedState with a per-client session cap. A
// maxSessionsPerClient of 0 (or less) means the default (4).
func NewSharedState(maxSessionsPerClient int) *SharedState {
	if maxSessionsPerClient <= 0 {
		maxSessionsPerClient = defaultMaxSessionsPerClient
	}
	return &SharedState{
		tokens:       make(map[[16]byte]*tokenEntry),
		byClient:     make(map[string][]*ServerSession),
		maxPerClient: maxSessionsPerClient,
	}
}

// ---------------------------------------------------------------------------
// Resume tokens

// tokenEntry is a resume token: the lease it protects, the client it belongs
// to, the listener and data plane that own the lease, and the session
// currently holding it (nil while in the resume grace).
type tokenEntry struct {
	clientID string
	lease    [4]byte
	dp       DataPlane
	listener *Listener
	owner    *ServerSession
	timer    *time.Timer
}

// registerToken records the lease behind a resume token for a live session.
func (sh *SharedState) registerToken(tok [16]byte, s *ServerSession, lease [4]byte, dp DataPlane) {
	sh.mu.Lock()
	sh.tokens[tok] = &tokenEntry{clientID: s.clientID, lease: lease, dp: dp, listener: s.listener, owner: s}
	sh.mu.Unlock()
}

// claimToken moves the lease behind tok to s when the token is live or in its
// grace period and belongs to the same client. A live previous session is
// returned so the caller can hand it over (detached and closed without
// releasing the lease) after the state lock is dropped.
func (sh *SharedState) claimToken(tok [16]byte, clientID string, s *ServerSession, dp DataPlane) (newTok [16]byte, lease [4]byte, old *ServerSession, ok bool) {
	sh.mu.Lock()
	e, found := sh.tokens[tok]
	if !found || e.clientID != clientID {
		sh.mu.Unlock()
		// A token that cannot be honoured is a miss: the caller allocates a
		// fresh lease instead of taking one over.
		sh.resumeMisses.Add(1)
		log.Printf("upn webrtc: resume token miss for client %s (unknown, expired or another client's); allocating a new lease", clientID)
		return [16]byte{}, [4]byte{}, nil, false
	}
	// Rotate the token on every claim: the token that travelled on the old
	// connection is spent, and the new session gets a fresh one for the same
	// lease.
	newTok = randomToken()
	delete(sh.tokens, tok)
	old = e.owner
	if old == s {
		old = nil
	}
	e.owner = s
	if e.dp == nil {
		e.dp = dp
	}
	lease = e.lease
	sh.tokens[newTok] = e
	sh.resumeHits.Add(1)
	sh.mu.Unlock()
	return newTok, lease, old, true
}

// releaseTokenLater leaves the lease of a closing session reserved for the
// resume grace, then releases it through the data plane.
func (sh *SharedState) releaseTokenLater(tok [16]byte, s *ServerSession, grace time.Duration) {
	sh.mu.Lock()
	e, ok := sh.tokens[tok]
	if !ok || e.owner != s {
		sh.mu.Unlock()
		return
	}
	e.owner = nil
	if grace <= 0 {
		delete(sh.tokens, tok)
		lease, dp := e.lease, e.dp
		sh.mu.Unlock()
		releaseLease(dp, lease)
		return
	}
	e.timer = time.AfterFunc(grace, func() { sh.expireToken(tok) })
	sh.mu.Unlock()
}

func (sh *SharedState) expireToken(tok [16]byte) {
	sh.mu.Lock()
	e, ok := sh.tokens[tok]
	if !ok || e.owner != nil {
		sh.mu.Unlock()
		return
	}
	delete(sh.tokens, tok)
	sh.mu.Unlock()
	sh.resumeExpired.Add(1)
	log.Printf("upn webrtc: resume grace expired for client %s lease %s; releasing it", e.clientID, FormatIPv4(e.lease))
	releaseLease(e.dp, e.lease)
}

// dropToken removes tok when s still owns it and releases its lease at once
// (no resume grace). It is the rollback path of attachLease and the close path
// of a revoked session.
func (sh *SharedState) dropToken(tok [16]byte, s *ServerSession) {
	sh.mu.Lock()
	e, ok := sh.tokens[tok]
	if !ok || (s != nil && e.owner != s) {
		sh.mu.Unlock()
		return
	}
	if e.timer != nil {
		e.timer.Stop()
	}
	delete(sh.tokens, tok)
	sh.mu.Unlock()
	releaseLease(e.dp, e.lease)
}

// dropClientTokens removes every resume token (live or in grace) of a client
// on listener l and releases the leases they hold.
func (sh *SharedState) dropClientTokens(clientID string, l *Listener) {
	type rel struct {
		dp    DataPlane
		lease [4]byte
	}
	var rels []rel
	sh.mu.Lock()
	for tok, e := range sh.tokens {
		if e.clientID != clientID || (l != nil && e.listener != l) {
			continue
		}
		if e.timer != nil {
			e.timer.Stop()
		}
		delete(sh.tokens, tok)
		rels = append(rels, rel{dp: e.dp, lease: e.lease})
	}
	sh.mu.Unlock()
	for _, r := range rels {
		releaseLease(r.dp, r.lease)
	}
}

func releaseLease(dp DataPlane, lease [4]byte) {
	if dp != nil {
		dp.Release(lease)
	}
}

// ---------------------------------------------------------------------------
// Per-client session index

func (sh *SharedState) addSession(s *ServerSession) {
	sh.mu.Lock()
	sh.byClient[s.clientID] = append(sh.byClient[s.clientID], s)
	sh.mu.Unlock()
}

func (sh *SharedState) removeSession(s *ServerSession) {
	sh.mu.Lock()
	list := sh.byClient[s.clientID]
	for i, cur := range list {
		if cur == s {
			list = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(sh.byClient, s.clientID)
	} else {
		sh.byClient[s.clientID] = list
	}
	sh.mu.Unlock()
}

// sessionsOf returns a snapshot of a client's live sessions, oldest first.
func (sh *SharedState) sessionsOf(clientID string) []*ServerSession {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return append([]*ServerSession(nil), sh.byClient[clientID]...)
}

// clientSessionCount returns how many live sessions a client has across all
// listeners.
func (sh *SharedState) clientSessionCount(clientID string) int {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return len(sh.byClient[clientID])
}

// oldestForEviction returns the session to close so that a new session for
// clientID fits under the per-client cap. It removes the returned session from
// the index and returns nil when the client is below its cap. The caller
// closes the returned session outside the lock.
func (sh *SharedState) oldestForEviction(clientID string) *ServerSession {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	list := sh.byClient[clientID]
	if len(list) < sh.maxPerClient {
		return nil
	}
	old := list[0]
	list = list[1:]
	if len(list) == 0 {
		delete(sh.byClient, clientID)
	} else {
		sh.byClient[clientID] = list
	}
	sh.perClientEvict.Add(1)
	return old
}

func (sh *SharedState) tokenCount(clientID string) int {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	n := 0
	for _, e := range sh.tokens {
		if e.clientID == clientID {
			n++
		}
	}
	return n
}
