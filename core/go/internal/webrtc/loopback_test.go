package webrtc

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"sync"
	"testing"
	"time"
)

const testToken = "0123456789abcdef0123456789abcdef0123456789abcdef" // 48 hex chars, same shape as the installer's token

func newRegistry(t *testing.T, clients map[string]string) *Registry {
	t.Helper()
	r := NewRegistry()
	for id, token := range clients {
		r.Set(id, CredentialKey(token), false)
	}
	return r
}

func startListener(t *testing.T, reg *Registry, hooks func(*ListenerConfig)) *Listener {
	t.Helper()
	cfg := ListenerConfig{
		Addr:            "127.0.0.1:0",
		Registry:        reg,
		MTU:             1100,
		IncludeLoopback: true,
		AuthTimeout:     5 * time.Second,
	}
	if hooks != nil {
		hooks(&cfg)
	}
	l, err := Listen(cfg)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func dialClient(t *testing.T, l *Listener, clientID, token string, tweak func(*DialConfig)) (*Session, error) {
	t.Helper()
	cfg := DialConfig{
		Endpoint:        l.Endpoint(),
		ClientID:        clientID,
		Key:             CredentialKey(token),
		IncludeLoopback: true,
		MTU:             1100,
		AuthTimeout:     5 * time.Second,
	}
	if tweak != nil {
		tweak(&cfg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return Dial(ctx, cfg)
}

func TestLoopbackSession(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	tunCh := make(chan *ServerSession, 1)
	var (
		mu       sync.Mutex
		gotTun   [][]byte
		tunReady = make(chan struct{}, 1)
	)
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.OnTun = func(s *ServerSession) {
			select {
			case tunCh <- s:
			default:
			}
		}
		c.OnTunMessage = func(s *ServerSession, p []byte) {
			mu.Lock()
			gotTun = append(gotTun, append([]byte(nil), p...))
			mu.Unlock()
			select {
			case tunReady <- struct{}{}:
			default:
			}
		}
	})

	start := time.Now()
	sess, err := dialClient(t, l, "alice", testToken, nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Logf("session established in %s (session_id=%s)", time.Since(start), sess.Auth.SessionID)
	defer sess.Close()

	if sess.Auth.Type != "auth_ok" || sess.Auth.SessionID == "" {
		t.Fatalf("unexpected auth ok: %+v", sess.Auth)
	}
	if sess.Auth.MTU != 1100 || sess.Auth.VPNIP == "" || sess.Auth.DNS == "" {
		t.Fatalf("unexpected auth ok payload: %+v", sess.Auth)
	}

	var srv *ServerSession
	select {
	case srv = <-tunCh:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not report the tun channel")
	}
	if !srv.Authed() {
		t.Fatal("server session not authenticated")
	}

	// Reliability of the in-band tun channel, as each side reports it.
	cliOrdered, cliMax := sess.TunReliability()
	if cliOrdered || cliMax == nil || *cliMax != 0 {
		t.Fatalf("client tun reliability: ordered=%v maxRetransmits=%v", cliOrdered, cliMax)
	}
	srvOrdered, srvMax, ok := srv.TunReliability()
	if !ok {
		t.Fatal("server has no tun channel")
	}
	if srvOrdered || srvMax == nil || *srvMax != 0 {
		t.Fatalf("server tun reliability: ordered=%v maxRetransmits=%v", srvOrdered, srvMax)
	}

	// tun channel round trip, both directions.
	if err := sess.SendTun([]byte("ping-from-client")); err != nil {
		t.Fatalf("SendTun(client): %v", err)
	}
	select {
	case <-tunReady:
	case <-time.After(3 * time.Second):
		t.Fatal("server did not receive tun packet")
	}
	mu.Lock()
	if len(gotTun) != 1 || string(gotTun[0]) != "ping-from-client" {
		t.Fatalf("server got %q", gotTun)
	}
	mu.Unlock()

	got := make(chan []byte, 1)
	sess.OnTun(func(p []byte) {
		select {
		case got <- append([]byte(nil), p...):
		default:
		}
	})
	if err := srv.SendTun([]byte("pong-from-server")); err != nil {
		t.Fatalf("SendTun(server): %v", err)
	}
	select {
	case p := <-got:
		if string(p) != "pong-from-server" {
			t.Fatalf("client got %q", p)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("client did not receive tun packet")
	}

	// Close and make sure the listener forgets the session.
	if err := sess.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(l.Sessions()) == 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("listener still has %d sessions after close", len(l.Sessions()))
}

func TestCredentialsAndRegistry(t *testing.T) {
	key := CredentialKey(testToken)
	if len(key) != 32 {
		t.Fatalf("key length %d", len(key))
	}
	if hex.EncodeToString(key) != hex.EncodeToString(CredentialKey(strings.ToUpper(testToken))) {
		t.Fatal("CredentialKey must be case-insensitive on the token")
	}
	w := int64(1000)
	a := DeriveCredentials("alice", key, w)
	b := DeriveCredentials("alice", key, w)
	if a != b {
		t.Fatal("derivation is not deterministic")
	}
	if !ValidCredential(a.ServerUfrag, a.ServerPwd) || !ValidCredential(a.ClientUfrag, a.ClientPwd) {
		t.Fatalf("derived values are not valid ICE credentials: %+v", a)
	}
	next := DeriveCredentials("alice", key, w+1)
	if a.ServerUfrag == next.ServerUfrag || a.ServerPwd == next.ServerPwd || a.ClientUfrag == next.ClientUfrag {
		t.Fatal("credentials must change every window")
	}
	if a.ServerUfrag == a.ClientUfrag || a.ServerPwd == a.ClientPwd {
		t.Fatal("server and client credentials must differ")
	}
	if other := DeriveCredentials("bob", key, w); other.ServerUfrag == a.ServerUfrag {
		t.Fatal("different client ids must derive different ufrags")
	}
	// H15: plain RFC 8445 credentials, no recognizable "upn" prefix: base64
	// of 18 random bytes for the ufrag and of 48 for the password.
	if strings.HasPrefix(a.ServerUfrag, "upn") || len(a.ServerUfrag) != 24 {
		t.Fatalf("unexpected ufrag shape: %q", a.ServerUfrag)
	}
	if len(a.ServerPwd) != 64 {
		t.Fatalf("unexpected pwd length: %d", len(a.ServerPwd))
	}
	if _, err := base64.RawStdEncoding.DecodeString(a.ServerUfrag); err != nil {
		t.Fatalf("ufrag is not raw base64: %v", err)
	}
	if _, err := base64.RawStdEncoding.DecodeString(a.ServerPwd); err != nil {
		t.Fatalf("pwd is not raw base64: %v", err)
	}

	remote, local, err := ParseUsername(a.ServerUfrag + ":" + a.ClientUfrag)
	if err != nil || remote != a.ServerUfrag || local != a.ClientUfrag {
		t.Fatalf("ParseUsername: %q %q %v", remote, local, err)
	}
	if _, _, err := ParseUsername("nocolon"); err == nil {
		t.Fatal("ParseUsername accepted a malformed value")
	}

	// Registry: current and previous window resolve; older/unknown do not.
	now := time.Unix(w*CredentialWindowSeconds+30, 0)
	reg := newRegistry(t, map[string]string{"alice": testToken})
	reg.SetClock(func() time.Time { return now })
	e, ok := reg.Lookup(a.ServerUfrag)
	if !ok || e.creds.ClientUfrag != a.ClientUfrag || e.creds.ServerPwd != a.ServerPwd {
		t.Fatalf("lookup current window failed: %v %+v", ok, e)
	}
	prev := DeriveCredentials("alice", key, w-1)
	if _, ok := reg.Lookup(prev.ServerUfrag); !ok {
		t.Fatal("lookup previous window failed")
	}
	old := DeriveCredentials("alice", key, w-2)
	if _, ok := reg.Lookup(old.ServerUfrag); ok {
		t.Fatal("lookup of an expired window succeeded")
	}
	if _, ok := reg.Lookup("upn" + strings.Repeat("0", 24)); ok {
		t.Fatal("lookup of an unknown ufrag succeeded")
	}
	// After the clock moves two windows, the old ufrag is no longer valid.
	reg.SetClock(func() time.Time { return now.Add(2 * CredentialWindowSeconds * time.Second) })
	if _, ok := reg.Lookup(a.ServerUfrag); ok {
		t.Fatal("ufrag still valid two windows later")
	}
	// Revocation removes it immediately.
	reg.SetClock(func() time.Time { return now })
	reg.Revoke("alice")
	if _, ok := reg.Lookup(a.ServerUfrag); ok {
		t.Fatal("revoked client's ufrag still resolves")
	}
	if _, ok := reg.Key("alice"); ok {
		t.Fatal("revoked client still has a key")
	}
}

func TestVerifyAuthMatrix(t *testing.T) {
	key := CredentialKey(testToken)
	now := time.Unix(1_800_000_000, 0)
	cliFP := Fingerprint([]byte("client-cert"))
	srvFP := Fingerprint([]byte("server-cert"))
	mk := func() *AuthRequest {
		r := &AuthRequest{
			Type: "auth", V: 2, ClientID: "alice", SessionID: "s1",
			CliFP: cliFP, SrvFP: srvFP, TS: now.Unix(),
		}
		r.MAC = hex.EncodeToString(AuthMAC(key, r.ClientID, r.SessionID, r.CliFP, r.SrvFP, r.TS))
		return r
	}
	if err := VerifyAuth(key, mk(), cliFP, srvFP, now); err != nil {
		t.Fatalf("valid auth rejected: %v", err)
	}
	// Fingerprint comparison is case/spacing insensitive.
	lower := strings.ToLower(cliFP)
	r := mk()
	r.CliFP = lower
	r.MAC = hex.EncodeToString(AuthMAC(key, r.ClientID, r.SessionID, r.CliFP, r.SrvFP, r.TS))
	if err := VerifyAuth(key, r, cliFP, srvFP, now); err != nil {
		t.Fatalf("lower-case fingerprint rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*AuthRequest)
	}{
		{"bad mac", func(r *AuthRequest) { r.MAC = strings.Repeat("00", 32) }},
		{"wrong client fingerprint", func(r *AuthRequest) { r.CliFP = Fingerprint([]byte("other")) }},
		{"wrong server fingerprint", func(r *AuthRequest) { r.SrvFP = Fingerprint([]byte("other")) }},
		{"stale timestamp", func(r *AuthRequest) { r.TS -= 3600 }},
		{"future timestamp", func(r *AuthRequest) { r.TS += 3600 }},
		{"mac of another session", func(r *AuthRequest) {
			r.SessionID = "s1"
			r.MAC = hex.EncodeToString(AuthMAC(key, r.ClientID, "s2", r.CliFP, r.SrvFP, r.TS))
		}},
		{"wrong key", func(r *AuthRequest) {
			r.MAC = hex.EncodeToString(AuthMAC(CredentialKey("another-token"), r.ClientID, r.SessionID, r.CliFP, r.SrvFP, r.TS))
		}},
		{"bad version", func(r *AuthRequest) { r.V = 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := mk()
			tc.mutate(r)
			if err := VerifyAuth(key, r, cliFP, srvFP, now); err == nil {
				t.Fatal("tampered auth accepted")
			}
		})
	}
}

func TestSynthesizedDescriptions(t *testing.T) {
	key := CredentialKey(testToken)
	c := DeriveCredentials("alice", key, 42)
	ep := Endpoint{Addr: "203.0.113.7", Port: 3478, Fingerprint: "sha-256 " + strings.Repeat("AB:", 31) + "AB"}
	if err := ep.Validate(); err != nil {
		t.Fatalf("endpoint validate: %v", err)
	}
	srv := SynthesizeServerDescription(ep, c.ServerUfrag, c.ServerPwd)
	for _, want := range []string{
		"m=application 3478 UDP/DTLS/SCTP webrtc-datachannel",
		"c=IN IP4 203.0.113.7",
		"a=candidate:1 1 udp 2122260223 203.0.113.7 3478 typ host ufrag " + c.ServerUfrag,
		"a=ice-ufrag:" + c.ServerUfrag,
		"a=ice-pwd:" + c.ServerPwd,
		"a=fingerprint:" + NormalizeFingerprint(ep.Fingerprint),
		"a=setup:passive",
		"a=sctp-port:5000",
	} {
		if !strings.Contains(srv, want) {
			t.Errorf("server description missing %q", want)
		}
	}
	if strings.Contains(srv, c.ClientUfrag) {
		t.Error("server description must not contain the client ufrag")
	}
	cli := SynthesizeClientDescription(c.ClientUfrag, c.ClientPwd)
	for _, want := range []string{
		"m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
		"a=ice-ufrag:" + c.ClientUfrag,
		"a=ice-pwd:" + c.ClientPwd,
		"a=setup:active",
		"c=IN IP4 0.0.0.0",
	} {
		if !strings.Contains(cli, want) {
			t.Errorf("client description missing %q", want)
		}
	}
	if strings.Contains(cli, "a=candidate") {
		t.Error("client description must not carry a candidate: the server learns the client address from its first STUN packet")
	}
	if strings.Contains(cli, c.ServerUfrag) {
		t.Error("client description must not contain the server ufrag")
	}

	bad := []Endpoint{
		{Addr: "example.com", Port: 3478, Fingerprint: ep.Fingerprint},
		{Addr: "::1", Port: 3478, Fingerprint: ep.Fingerprint},
		{Addr: "203.0.113.7", Port: 0, Fingerprint: ep.Fingerprint},
		{Addr: "203.0.113.7", Port: 3478, Fingerprint: "sha-256 short"},
	}
	for i, b := range bad {
		if err := b.Validate(); err == nil {
			t.Errorf("bad endpoint %d accepted", i)
		}
	}
}
