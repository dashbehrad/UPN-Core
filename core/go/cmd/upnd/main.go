package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"math"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/upn-network/upn/core/go/internal/controller"
	"github.com/upn-network/upn/core/go/internal/ipc"
	"github.com/upn-network/upn/core/go/internal/profile"
	"github.com/upn-network/upn/core/go/internal/servervpn"
	"github.com/upn-network/upn/core/go/internal/webrtc"
)

const CoreVersion = "2.0"

const (
	defaultMaxPeers       = 250
	authAttemptsPerMinute = 20
	authBurst             = 20
)

// serverFileConfig is the daemon's view of server.json. Since M8 the server is
// WebRTC-only: the UDP listener(s) described by webrtc_port / webrtc_alt_ports
// are the only tunnel transports. The old TLS listener keys (ws_port,
// tcp_tls_port, quic_port, relay_port, tls_cert_path, tls_key_path) are
// ignored if a file still carries them; see legacyServerConfigKeys.
type serverFileConfig struct {
	ServerPeerID        string   `json:"server_peer_id"`
	IPv4Subnet          string   `json:"ipv4_subnet"`
	MTU                 uint16   `json:"mtu"`
	DNSResolvers        []string `json:"dns_resolvers"`
	AllowPrivateTargets bool     `json:"allow_private_targets"`
	AllowedTargetCIDRs  []string `json:"allowed_target_cidrs"`
	PublicEndpoint      string   `json:"public_endpoint"`
	Domain              string   `json:"domain"`
	MaxPeers            uint32   `json:"max_peers"`

	// WebRTC: the UDP listener(s). webrtc_port is required; webrtc_alt_ports
	// are bound as well so a filtered primary port can be bypassed.
	WebrtcPort         *uint16  `json:"webrtc_port"`
	WebrtcAltPorts     []uint16 `json:"webrtc_alt_ports"`
	WebrtcDTLSCertPath string   `json:"webrtc_dtls_cert_path"`
	WebrtcDTLSKeyPath  string   `json:"webrtc_dtls_key_path"`
	// HandshakeMTU (optional) is the DTLS handshake MTU of the WebRTC
	// listeners: the server's handshake flight is fragmented into DTLS
	// records no larger than this, matching the Smart TUN client setting of
	// the same name. Unset keeps pion's default (1200), which every client
	// handles unchanged; the installer writes 64 (the Smart TUN default).
	HandshakeMTU *int `json:"handshake_mtu,omitempty"`
}

// legacyServerConfigKeys lists the server.json keys that only configured the
// removed TLS transports (and the TLS certificate / server.pin they used).
var legacyServerConfigKeys = []string{
	"ws_port", "tcp_tls_port", "quic_port", "relay_port", "tls_cert_path", "tls_key_path",
}

// legacyServerConfigKeysPresent reports which removed keys a server.json still
// contains, so the daemon can tell the operator they are ignored.
func legacyServerConfigKeysPresent(raw []byte) []string {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	var present []string
	for _, k := range legacyServerConfigKeys {
		if _, ok := m[k]; ok {
			present = append(present, k)
		}
	}
	return present
}

type clientRecord struct {
	ClientID string `json:"client_id"`
	Revoked  bool   `json:"revoked"`
	// CredentialKey is the hex of webrtc.CredentialKey(token), the key the
	// WebRTC listener derives ICE ufrags from. It is the only credential a
	// WebRTC-only server needs: the token itself is never stored. Records
	// without it (written before M8 or by hand) cannot authenticate and are
	// skipped.
	CredentialKey string `json:"credential_key,omitempty"`
	// ExpiresAt is the client's credential expiry (unix seconds, 0 = never).
	// Review M5: once it passes, the client's ufrags stop resolving and its
	// key is refused until the record is extended.
	ExpiresAt int64 `json:"expires_at,omitempty"`
}

func loadClientRecords(clientsPath string) ([]clientRecord, error) {
	raw, err := os.ReadFile(clientsPath)
	if err != nil {
		return nil, err
	}
	var recs []clientRecord
	if err := json.Unmarshal(raw, &recs); err != nil {
		return nil, err
	}
	return recs, nil
}

// clientStore caches clients.json and only re-reads it when the file's size or
// modification time changes, so a busy server does not parse the file for
// every WebRTC session.
type clientStore struct {
	path string

	mu   sync.Mutex
	mod  time.Time
	size int64
	recs []clientRecord
	ok   bool

	// Review M15: remember the version of clients.json that failed to load so
	// the last good list keeps being served and the warning is logged once.
	failed  bool
	badMod  time.Time
	badSize int64
}

func newClientStore(path string) *clientStore {
	return &clientStore{path: path}
}

func (s *clientStore) snapshot() []clientRecord {
	info, err := os.Stat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.mu.Lock()
			s.recs = nil
			s.ok = false
			s.failed = false
			s.mu.Unlock()
			return nil
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.ok {
			return s.recs
		}
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ok && info.ModTime().Equal(s.mod) && info.Size() == s.size {
		return s.recs
	}
	if s.failed && info.ModTime().Equal(s.badMod) && info.Size() == s.badSize {
		return s.recs
	}
	recs, err := loadClientRecords(s.path)
	if err != nil {
		log.Printf("warning: cannot load clients file %s: %v (keeping %d previously loaded client(s))", s.path, err, len(s.recs))
		s.failed = true
		s.badMod = info.ModTime()
		s.badSize = info.Size()
		return s.recs
	}
	s.recs = recs
	s.ok = true
	s.failed = false
	s.mod = info.ModTime()
	s.size = info.Size()
	return recs
}

type rawTunnelGetter func() (*servervpn.RawServer, error)

// tokenBucket is a single client IP's handshake allowance.
type tokenBucket struct {
	tokens float64
	last   time.Time
}

// ipLimiter bounds how fast one remote IP can open WebRTC sessions (new
// sessions are created on the first STUN request), which limits online
// guessing of credentials and blunt floods. The WebRTC listener hands every
// new-session candidate to limiter.allow.
type ipLimiter struct {
	mu      sync.Mutex
	buckets map[string]*tokenBucket
	rate    float64
	burst   float64
	now     func() time.Time
	lastGC  time.Time
}

func newIPLimiter(perMinute, burst float64) *ipLimiter {
	return &ipLimiter{
		buckets: make(map[string]*tokenBucket),
		rate:    perMinute / 60.0,
		burst:   burst,
		now:     time.Now,
	}
}

func (l *ipLimiter) allow(key string) bool {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastGC) > time.Minute {
		for k, b := range l.buckets {
			if now.Sub(b.last) > 10*time.Minute {
				delete(l.buckets, k)
			}
		}
		l.lastGC = now
	}
	b := l.buckets[key]
	if b == nil {
		b = &tokenBucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens = math.Min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// publicDNSResolver returns the resolver if it is a usable public unicast IP.
// Loopback, private, link-local and unspecified addresses are refused so the
// server never advertises an address that is meaningless or dangerous to a
// remote client.
func publicDNSResolver(s string) (string, bool) {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return "", false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
		return "", false
	}
	return ip.String(), true
}

func serverDNSResolver(resolvers []string) string {
	for _, r := range resolvers {
		if valid, ok := publicDNSResolver(r); ok {
			return valid
		}
		log.Printf("warning: ignoring unusable DNS resolver %q advertised to tunnel clients", r)
	}
	return "9.9.9.9"
}

// usableDNSResolvers returns every usable public resolver in configured order.
// These are the upstreams of the in-tunnel DNS proxy that upnd runs on the
// tunnel gateway address. When fewer than two are configured, public fallbacks
// (9.9.9.9, 1.1.1.1) are appended so one dead resolver cannot break DNS for
// every client.
func usableDNSResolvers(resolvers []string) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, len(resolvers)+2)
	for _, r := range resolvers {
		valid, ok := publicDNSResolver(r)
		if !ok {
			if strings.TrimSpace(r) != "" {
				log.Printf("warning: ignoring unusable DNS resolver %q for the in-tunnel DNS proxy", r)
			}
			continue
		}
		if !seen[valid] {
			seen[valid] = true
			out = append(out, valid)
		}
	}
	for _, fallback := range []string{"9.9.9.9", "1.1.1.1"} {
		if len(out) >= 2 {
			break
		}
		if !seen[fallback] {
			seen[fallback] = true
			out = append(out, fallback)
		}
	}
	return out
}

// startServerListeners starts the WebRTC UDP listener(s) described by
// server.json. It is the only server-side tunnel transport since M8.
func startServerListeners(cfgPath string) {
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		log.Printf("warning: cannot read server config %s: %v", cfgPath, err)
		return
	}
	var cfg serverFileConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Printf("warning: invalid server config %s: %v", cfgPath, err)
		return
	}
	if legacy := legacyServerConfigKeysPresent(raw); len(legacy) > 0 {
		log.Printf("note: %s still has legacy transport keys %v; they are ignored (WebRTC is the only transport)", cfgPath, legacy)
	}
	clientsPath := filepath.Join(filepath.Dir(cfgPath), "clients.json")
	if strings.TrimSpace(cfg.ServerPeerID) == "" {
		log.Printf("note: server_peer_id is empty; WebRTC sessions authenticate clients by their credential key")
	}

	// The exit node never proxies to itself, even when private targets are
	// allowlisted: its own interface addresses and public endpoint are always
	// denied (M3). A wizard-written server.json has no allow_private_targets
	// key, so the policy is strict (public destinations only).
	policy, perr := serverEgressPolicy(cfg)
	if perr != nil {
		log.Printf("warning: invalid egress policy in %s: %v; enforcing public-only destinations", cfgPath, perr)
	}

	subnet := strings.TrimSpace(cfg.IPv4Subnet)
	if subnet == "" {
		subnet = servervpn.DefaultTunnelSubnet
	}
	upstreams := usableDNSResolvers(cfg.DNSResolvers)
	vpnCfg := servervpn.Config{
		Interface: "upn-srv0",
		Subnet:    subnet,
		// The TUN MTU is the tunnel MTU of the issued upn://v2 profiles
		// (clamped to 1100..1500, default 1280), so the kernel never hands
		// the data plane a packet larger than a client's TUN accepts and
		// the forward-chain MSS clamp (MTU-40) matches the profile.
		MTU:          webrtc.ClampProfileMTU(int(cfg.MTU)),
		Policy:       policy,
		DNS:          serverDNSResolver(cfg.DNSResolvers),
		DNSUpstreams: upstreams,
	}
	log.Printf("upn: in-tunnel DNS proxy will answer on the tunnel gateway address; upstream resolvers: %v", upstreams)
	var rawMu sync.Mutex
	var rawSrv *servervpn.RawServer
	getRaw := func() (*servervpn.RawServer, error) {
		rawMu.Lock()
		defer rawMu.Unlock()
		if rawSrv != nil {
			return rawSrv, nil
		}
		srv, err := servervpn.New(vpnCfg)
		if err != nil {
			return nil, err
		}
		rawSrv = srv
		return rawSrv, nil
	}

	maxPeers := int(cfg.MaxPeers)
	if maxPeers <= 0 {
		maxPeers = defaultMaxPeers
	}
	clients := newClientStore(clientsPath)
	limiter := newIPLimiter(authAttemptsPerMinute, authBurst)

	startWebrtcListeners(cfg, cfgPath, getRaw, policy, upstreams, clients, limiter, maxPeers)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	// Review M15: replacing the file with a root-owned temp file would leave
	// clients.json unreadable to the unprivileged upn service after
	// `sudo upnd -add-client`. Keep the existing file's mode and owner.
	uid, gid := -1, -1
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
		uid, gid = fileOwner(fi)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".upn-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := chownFile(tmp, uid, gid); err != nil {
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
	return os.Rename(tmpName, path)
}

// setupLogging mirrors daemon output to a file on Windows, where upnd runs
// hidden without a console and startup failures would otherwise be invisible.
func setupLogging() {
	if runtime.GOOS != "windows" {
		return
	}
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		return
	}
	dir := filepath.Join(local, "UPN")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	path := filepath.Join(dir, "upnd.log")
	if info, err := os.Stat(path); err == nil && info.Size() > 1<<20 {
		_ = os.Remove(path)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	log.SetOutput(io.MultiWriter(os.Stderr, f))
}

func main() {
	socketPath := flag.String("socket", ipc.DefaultSocketPath(), "IPC socket or named pipe path")
	tokenPath := flag.String("token-file", ipc.DefaultTokenPath(), "IPC authentication token file")
	serverConfigPath := flag.String("server-config", "", "Optional path to UPN server.json for server listener mode")
	importProfile := flag.String("import-profile", "", "Import a upn://v2 profile URI into the profile store and exit (upn://v1 profiles are rejected)")
	// L9: the password is never a flag default, so `-h` and process listings
	// do not show UPN_PROFILE_PASSWORD. The environment is read after Parse.
	profilePassword := flag.String("profile-password", "", "Password for -import-profile / -add-client (default: $UPN_PROFILE_PASSWORD)")
	addClient := flag.String("add-client", "", "Server mode: add a client to clients.json and print its upn://v2 profile URI, then exit (requires -server-config and -profile-password)")
	clientExpiresDays := flag.Int("client-expires-days", 0, "Server mode: with -add-client, expire the new client's credential and profile after N days (0 = never)")
	ipcPortFile := flag.String("ipc-port-file", "", "Windows: path of the loopback IPC port file (default: %LOCALAPPDATA%\\UPN\\ipc-port); set by UAC self-elevation")
	noElevate := flag.Bool("no-elevate", false, "Windows: do not relaunch through UAC; run unelevated (System Proxy mode only, TUN mode unavailable)")
	flag.Parse()
	if *profilePassword == "" {
		*profilePassword = os.Getenv("UPN_PROFILE_PASSWORD")
	}

	setupLogging()

	if *importProfile != "" {
		sum, err := importProfileURI(profile.NewStore(), *importProfile, *profilePassword)
		if err != nil {
			log.Fatalf("import profile: %v", err)
		}
		log.Printf("imported profile %s (%s) format=%d endpoints=%v", sum.ProfileID, sum.ProfileName, sum.ProfileFormat, sum.ServerEndpoints)
		return
	}

	if *addClient != "" {
		if *serverConfigPath == "" {
			log.Fatalf("add client: -server-config is required")
		}
		// The URI is the only output on stdout: callers capture it verbatim.
		if err := enrollClient(*serverConfigPath, *addClient, *profilePassword, *clientExpiresDays, os.Stdout); err != nil {
			log.Fatalf("add client: %v", err)
		}
		return
	}

	// M21: Windows TUN mode needs administrator rights for the Wintun
	// adapter, but the installer and the desktop app start upnd unelevated.
	// The daemon relaunches itself through UAC once and this process exits;
	// if the user declines, it keeps running unelevated so System Proxy mode
	// still works (TUN activation then fails into the automatic fallback).
	elevOpts := elevateOptions{
		SocketPath: *socketPath,
		TokenPath:  *tokenPath,
		PortFile:   *ipcPortFile,
		NoElevate:  *noElevate,
	}
	if *serverConfigPath == "" && maybeSelfElevate(elevOpts) {
		return
	}
	log.Printf("upnd %s starting (socket=%s token=%s elevated=%v)", CoreVersion, *socketPath, *tokenPath, isElevated())

	tok, err := ipc.LoadOrCreateToken(*tokenPath)
	if err != nil {
		log.Fatalf("failed to initialize IPC token: %v", err)
	}

	if *serverConfigPath != "" {
		startServerListeners(*serverConfigPath)
	}

	ctrl := controller.NewController()
	srv := ipc.NewServer(ctrl, tok, CoreVersion)
	if *ipcPortFile != "" {
		srv.SetLoopbackPortPath(*ipcPortFile)
	}
	// Windows: when the user selects TUN mode while this daemon is unelevated,
	// ask for administrator rights again instead of staying on System Proxy
	// until the next restart. The elevated instance takes the IPC over.
	go watchTunElevation(ctrl, elevOpts)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		_ = ctrl.Disconnect()
		_ = srv.Close()
		os.Exit(0)
	}()

	log.Printf("upnd %s listening on %s", CoreVersion, *socketPath)
	if err := srv.ListenAndServe(*socketPath); err != nil {
		log.Fatalf("IPC server error: %v", err)
	}
}
