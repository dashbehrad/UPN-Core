package main

import (
	"encoding/hex"
	"fmt"
	"log"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/upn-network/upn/core/go/internal/netpolicy"
	"github.com/upn-network/upn/core/go/internal/webrtc"
)

// rawDataPlane adapts the lazily created *servervpn.RawServer to
// webrtc.DataPlane. It is the only data plane on the server: same TUN device,
// same address pool, same NAT, same in-tunnel DNS proxy, same egress policy
// the removed UPN1/UPN2 transports used.
type rawDataPlane struct {
	get rawTunnelGetter
}

func (d *rawDataPlane) Reserve() ([4]byte, error) {
	s, err := d.get()
	if err != nil {
		return [4]byte{}, err
	}
	return s.Reserve()
}

func (d *rawDataPlane) Release(ip [4]byte) {
	if s, err := d.get(); err == nil {
		s.Release(ip)
	}
}

func (d *rawDataPlane) AttachClientKeepLease(ip [4]byte, deliver func([]byte)) func() {
	s, err := d.get()
	if err != nil {
		log.Printf("warning: WebRTC data plane unavailable: %v", err)
		return func() {}
	}
	return s.AttachClientKeepLease(ip, deliver)
}

func (d *rawDataPlane) InjectClientPacket(ip [4]byte, pkt []byte) {
	if s, err := d.get(); err == nil {
		s.InjectClientPacket(ip, pkt)
	}
}

// Gateway implements the optional webrtc gatewayProvider interface: the
// tunnel gateway advertised to clients in AUTH_OK.
func (d *rawDataPlane) Gateway() string {
	if s, err := d.get(); err == nil {
		return s.Gateway()
	}
	return ""
}

func (d *rawDataPlane) Info() (int, string) {
	if s, err := d.get(); err == nil {
		return s.Info()
	}
	return 0, ""
}

// webrtcRegistrySync applies clients.json changes to the WebRTC credential
// registry. A record is usable only if it carries credential_key (hex of
// SHA256("upn-cred-v2|" + lowercase(token)), see webrtc.CredentialKey): the
// server never stores the token itself, and no other transport exists that
// could accept a record without the key.
type webrtcRegistrySync struct {
	mu      sync.Mutex
	applied map[string]string // client id -> "keyhex|active" or "keyhex|revoked"
}

func credentialKeyFromHex(s string) ([]byte, bool) {
	key, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(key) != 32 {
		return nil, false
	}
	return key, true
}

// apply diffs recs against what was last applied and returns how many
// non-revoked clients with a valid credential key the registry now holds.
func (w *webrtcRegistrySync) apply(reg *webrtc.Registry, recs []clientRecord) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.applied == nil {
		w.applied = make(map[string]string)
	}
	next := make(map[string]string, len(recs))
	active := 0
	for _, rec := range recs {
		if rec.ClientID == "" {
			continue
		}
		key, ok := credentialKeyFromHex(rec.CredentialKey)
		if !ok {
			continue
		}
		state := hex.EncodeToString(key)
		if rec.Revoked {
			state += "|revoked"
		} else {
			state += "|active"
			active++
		}
		// Review M5: the expiry is part of the applied state, so extending or
		// shortening it in clients.json is picked up like a key change.
		state += "|" + strconv.FormatInt(rec.ExpiresAt, 10)
		next[rec.ClientID] = state
		if w.applied[rec.ClientID] != state {
			reg.SetWithExpiry(rec.ClientID, key, rec.Revoked, rec.ExpiresAt)
		}
	}
	for id := range w.applied {
		if _, ok := next[id]; !ok {
			reg.Set(id, nil, false)
		}
	}
	w.applied = next
	return active
}

// webrtcListeners keeps the listeners alive for the process lifetime.
var webrtcListeners struct {
	mu  sync.Mutex
	ls  []*webrtc.Listener
	reg *webrtc.Registry
}

// startWebrtcListeners binds the WebRTC UDP listeners (webrtc_port plus the
// optional webrtc_alt_ports). Since M8 they are the server's only tunnel
// transport, so a config without webrtc_port is an error, not a no-op.
func startWebrtcListeners(cfg serverFileConfig, cfgPath string, getRaw rawTunnelGetter, policy netpolicy.Policy, upstreams []string, clients *clientStore, limiter *ipLimiter, maxPeers int) {
	if cfg.WebrtcPort == nil || *cfg.WebrtcPort == 0 {
		log.Printf("error: %s has no webrtc_port; WebRTC is the only tunnel transport (set webrtc_port, e.g. 443)", cfgPath)
		return
	}
	certPath := strings.TrimSpace(cfg.WebrtcDTLSCertPath)
	keyPath := strings.TrimSpace(cfg.WebrtcDTLSKeyPath)
	if certPath == "" {
		certPath = filepath.Join(filepath.Dir(cfgPath), "certs", "webrtc_dtls_cert.pem")
	}
	if keyPath == "" {
		keyPath = filepath.Join(filepath.Dir(cfgPath), "certs", "webrtc_dtls_key.pem")
	}
	ident, err := webrtc.LoadOrCreateIdentity(certPath, keyPath, "upn-webrtc-server")
	if err != nil {
		log.Printf("error: cannot load or create the WebRTC DTLS identity: %v", err)
		return
	}
	pinPath := filepath.Join(filepath.Dir(certPath), "webrtc.pin")
	if err := writeFileAtomic(pinPath, []byte(ident.Fingerprint+"\n"), 0o644); err != nil {
		log.Printf("warning: cannot write WebRTC pin file %s: %v", pinPath, err)
	}

	// upn://v2 profiles carry the server's Ed25519 signing identity; the key
	// lives next to the DTLS identity so `upnd -add-client` finds the same one.
	profileKeyPath := filepath.Join(filepath.Dir(certPath), "identity_ed25519.key")
	profilePubPath := filepath.Join(filepath.Dir(certPath), "identity_ed25519.pub")
	if pid, perr := webrtc.LoadOrCreateProfileIdentity(profileKeyPath, profilePubPath); perr != nil {
		log.Printf("warning: cannot load or create the upn://v2 profile signing identity %s: %v", profileKeyPath, perr)
	} else {
		log.Printf("upnd WebRTC: upn://v2 profile signing identity %s (public key file %s)", pid.PublicHex, profilePubPath)
	}

	// The SCTP MSS clamp below must match the MTU written into upn://v2
	// profiles, so both use the WebRTC data-plane range (1100-1500, default
	// 1280, which makes the clamp MTU-40 = 1240).
	mtu := webrtc.ClampProfileMTU(int(cfg.MTU))
	hsMTU, hsNote := resolveHandshakeMTU(cfg)
	if hsNote != "" {
		log.Printf("%s", hsNote)
	}

	reg := webrtc.NewRegistry()
	sync := &webrtcRegistrySync{}
	active := sync.apply(reg, clients.snapshot())
	log.Printf("upnd WebRTC: %d client(s) with a WebRTC credential key, DTLS fingerprint %s (pin file %s)", active, ident.Fingerprint, pinPath)

	dp := &rawDataPlane{get: getRaw}
	mss := mtu - 40
	if mss < 536 {
		mss = 0
	}
	streams := webrtc.NewStreamDialer(policy, mss)
	resolver := webrtc.NewUpstreamResolver(upstreams)

	ports := []uint16{*cfg.WebrtcPort}
	for _, p := range cfg.WebrtcAltPorts {
		if p != 0 && p != *cfg.WebrtcPort {
			ports = append(ports, p)
		}
	}
	// M6: one SharedState for the whole server process, shared by every
	// listener port, so a session that reconnects to another port resumes the
	// same lease and the per-client session cap is server-wide.
	shared := webrtc.NewSharedState(0)
	var ls []*webrtc.Listener
	for _, port := range ports {
		lcfg := webrtc.ListenerConfig{
			Addr:         fmt.Sprintf("0.0.0.0:%d", port),
			Registry:     reg,
			Identity:     ident,
			MTU:          mtu,
			HandshakeMTU: hsMTU,
			DataPlane:    dp,
			Streams:      streams,
			Resolver:     resolver,
			ResumeGrace:  30 * time.Second,
			Shared:       shared,
			AllowSession: func(r netip.AddrPort) bool {
				return limiter.allow(r.Addr().String())
			},
			MaxSessions: maxPeers,
			AuthTimeout: 10 * time.Second,
			OnAuth: func(s *webrtc.ServerSession) {
				ip, _ := s.Lease()
				log.Printf("upnd WebRTC: session %s authenticated (client=%s lease=%s)", s.ID(), s.ClientID(), webrtc.FormatIPv4(ip))
			},
		}
		l, err := webrtc.Listen(lcfg)
		if err != nil {
			log.Printf("warning: failed to listen WebRTC UDP on %s: %v", lcfg.Addr, err)
			continue
		}
		ls = append(ls, l)
		log.Printf("upnd server listening WebRTC on udp %s (Direct-style: STUN-created sessions, DTLS fingerprint %s, mtu %d, handshake_mtu %d, max_peers=%d)", lcfg.Addr, ident.Fingerprint, mtu, hsMTU, maxPeers)
	}
	if len(ls) == 0 {
		log.Printf("error: no WebRTC listener could be started")
		return
	}
	webrtcListeners.mu.Lock()
	webrtcListeners.ls = append(webrtcListeners.ls, ls...)
	webrtcListeners.reg = reg
	webrtcListeners.mu.Unlock()

	// Revocation and new clients: re-read clients.json (cached by mtime/size)
	// every few seconds and diff it into the registry.
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for range t.C {
			n := sync.apply(reg, clients.snapshot())
			_ = n
		}
	}()
}
