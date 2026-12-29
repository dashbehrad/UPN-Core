package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"github.com/upn-network/upn/core/go/internal/controller"
	"github.com/upn-network/upn/core/go/internal/ipc"
	"github.com/upn-network/upn/core/go/internal/netpolicy"
	"github.com/upn-network/upn/core/go/internal/profile"
	"github.com/upn-network/upn/core/go/internal/servervpn"
	"github.com/upn-network/upn/core/go/internal/wsconn"
	"github.com/upn-network/upn/core/go/transport"
)

const CoreVersion = "1.0"

const (
	defaultMaxPeers         = 250
	handshakeTimeout        = 10 * time.Second
	maxHandshakeConcurrency = 64
	authAttemptsPerMinute   = 20
	authBurst               = 20
	relayIdleTimeout        = 15 * time.Minute
	maxHeaderLineBytes      = 2048
)

type serverFileConfig struct {
	QuicPort            *uint16  `json:"quic_port"`
	TcpTlsPort          *uint16  `json:"tcp_tls_port"`
	WsPort              *uint16  `json:"ws_port"`
	RelayPort           *uint16  `json:"relay_port"`
	ServerPeerID        string   `json:"server_peer_id"`
	IPv4Subnet          string   `json:"ipv4_subnet"`
	MTU                 uint16   `json:"mtu"`
	DNSResolvers        []string `json:"dns_resolvers"`
	AllowPrivateTargets bool     `json:"allow_private_targets"`
	AllowedTargetCIDRs  []string `json:"allowed_target_cidrs"`
	PublicEndpoint      string   `json:"public_endpoint"`
	Domain              string   `json:"domain"`
	TLSCertPath         string   `json:"tls_cert_path"`
	TLSKeyPath          string   `json:"tls_key_path"`
	MaxPeers            uint32   `json:"max_peers"`

	// WebRTC (M2): the UDP listener is enabled only when webrtc_port is set.
	// The legacy TLS listeners above stay as they are.
	WebrtcPort         *uint16  `json:"webrtc_port"`
	WebrtcAltPorts     []uint16 `json:"webrtc_alt_ports"`
	WebrtcDTLSCertPath string   `json:"webrtc_dtls_cert_path"`
	WebrtcDTLSKeyPath  string   `json:"webrtc_dtls_key_path"`
}

type clientRecord struct {
	ClientID        string `json:"client_id"`
	AuthTokenSHA256 string `json:"auth_token_sha256,omitempty"`
	Revoked         bool   `json:"revoked"`
	// CredentialKey is the hex of webrtc.CredentialKey(token), the key the
	// WebRTC listener derives ICE ufrags from. Optional: records without it
	// can still use the legacy transports but cannot use WebRTC.
	CredentialKey string `json:"credential_key,omitempty"`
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

func validAuthToken(tok string) bool {
	if len(tok) < 32 || len(tok) > 128 {
		return false
	}
	for _, c := range []byte(tok) {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// clientStore caches clients.json and only re-reads it when the file's size or
// modification time changes, so a busy server does not parse the file for
// every tunnel handshake.
type clientStore struct {
	path string

	mu   sync.Mutex
	mod  time.Time
	size int64
	recs []clientRecord
	ok   bool
}

func newClientStore(path string) *clientStore {
	return &clientStore{path: path}
}

func (s *clientStore) snapshot() []clientRecord {
	info, err := os.Stat(s.path)
	if err != nil {
		s.mu.Lock()
		s.recs = nil
		s.ok = false
		s.mu.Unlock()
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ok && info.ModTime().Equal(s.mod) && info.Size() == s.size {
		return s.recs
	}
	recs, err := loadClientRecords(s.path)
	if err != nil {
		log.Printf("warning: cannot load clients file %s: %v", s.path, err)
		s.recs = nil
		s.ok = false
		return nil
	}
	s.recs = recs
	s.ok = true
	s.mod = info.ModTime()
	s.size = info.Size()
	return recs
}

// authorized reports whether clientID belongs to an active client and whether
// the presented token matches the SHA-256 hash bound to that enrollment.
// Records without a bound hash are rejected: there is no unauthenticated
// legacy mode.
func (s *clientStore) authorized(clientID, presentedToken string) bool {
	if clientID == "" || len(clientID) > 128 || !validAuthToken(presentedToken) {
		return false
	}
	sum := sha256.Sum256([]byte(presentedToken))
	presentedHash := hex.EncodeToString(sum[:])
	for _, r := range s.snapshot() {
		if subtle.ConstantTimeCompare([]byte(r.ClientID), []byte(clientID)) != 1 {
			continue
		}
		if r.Revoked {
			return false
		}
		want := strings.ToLower(strings.TrimSpace(r.AuthTokenSHA256))
		if want == "" {
			return false
		}
		return subtle.ConstantTimeCompare([]byte(presentedHash), []byte(want)) == 1
	}
	return false
}

type rawTunnelGetter func() (*servervpn.RawServer, error)

func peerMatches(expectedPeerID, peerID string) bool {
	if expectedPeerID == "" {
		return true
	}
	return subtle.ConstantTimeCompare([]byte(expectedPeerID), []byte(peerID)) == 1
}

// tokenBucket is a single client IP's handshake allowance.
type tokenBucket struct {
	tokens float64
	last   time.Time
}

// ipLimiter bounds how fast one remote IP can open tunnel connections, which
// limits online guessing of client IDs and tokens and blunt connection floods.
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

// tunnelRuntime holds the state shared by every tunnel listener: the client
// store, egress policy, concurrency limits and the lazy raw-tunnel server.
type tunnelRuntime struct {
	expectedPeerID string
	clients        *clientStore
	getRaw         rawTunnelGetter
	policy         netpolicy.Policy
	// allowRaw is true on listeners that accept raw UPN1/UPN2 streams inside
	// TLS; WebSocket-only listeners reject anything that is not an upgrade.
	allowRaw   bool
	limiter    *ipLimiter
	handshakes chan struct{}
	peers      chan struct{}
}

func (rt *tunnelRuntime) acquirePeer() bool {
	if rt.peers == nil {
		return true
	}
	select {
	case rt.peers <- struct{}{}:
		return true
	default:
		return false
	}
}

func (rt *tunnelRuntime) releasePeer() {
	if rt.peers != nil {
		<-rt.peers
	}
}

func remoteIP(addr net.Addr) string {
	if addr == nil {
		return "unknown"
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

// authorize checks the peer identity and client token. Failures always answer
// with the same ERR unauthorized_client line so a prober cannot tell whether
// the peer id, the client id or the token was wrong.
func (rt *tunnelRuntime) authorize(c net.Conn, remote, peerID, clientID, token string) bool {
	if !peerMatches(rt.expectedPeerID, peerID) || !rt.clients.authorized(clientID, token) {
		log.Printf("upnd auth failed from %s (client=%q)", remote, clientID)
		_, _ = c.Write([]byte("ERR unauthorized_client\n"))
		return false
	}
	if !rt.acquirePeer() {
		log.Printf("upnd max_peers reached; rejecting client %q from %s", clientID, remote)
		_, _ = c.Write([]byte("ERR server_busy\n"))
		return false
	}
	return true
}

// readHeaderLine reads the first protocol line with a hard length cap so a
// client cannot make the server allocate an unbounded buffer.
func readHeaderLine(br *bufio.Reader) (string, error) {
	line, err := br.ReadSlice('\n')
	if err != nil {
		if errors.Is(err, bufio.ErrBufferFull) {
			return "", errors.New("header line too long")
		}
		return "", err
	}
	if len(line) > maxHeaderLineBytes {
		return "", errors.New("header line too long")
	}
	return string(line), nil
}

func (rt *tunnelRuntime) handleTunnelConn(c net.Conn, remote string) {
	defer c.Close()
	br := bufio.NewReaderSize(c, 4096)
	_ = c.SetReadDeadline(time.Now().Add(handshakeTimeout))
	line, err := readHeaderLine(br)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}
	parts := strings.Fields(line)
	if len(parts) == 0 {
		_, _ = c.Write([]byte("ERR invalid_header\n"))
		return
	}
	if parts[0] == "UPN2" {
		rt.handleRawTunnelConn(c, br, parts, remote)
		return
	}
	if parts[0] != "UPN1" || (len(parts) != 4 && len(parts) != 5) {
		_, _ = c.Write([]byte("ERR invalid_header\n"))
		return
	}
	peerID, clientID, target := parts[1], parts[2], parts[3]
	authToken := ""
	if len(parts) == 5 {
		authToken = parts[4]
	}
	if !rt.authorize(c, remote, peerID, clientID, authToken) {
		return
	}
	defer rt.releasePeer()

	// Reserved target: confirm an authenticated session without dialing any
	// destination. Used by the client to verify the tunnel control path.
	if target == "-" {
		_, _ = c.Write([]byte("OK\n"))
		return
	}

	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		_, _ = c.Write([]byte("ERR invalid_target\n"))
		return
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 || host == "" {
		_, _ = c.Write([]byte("ERR invalid_target\n"))
		return
	}

	resolveCtx, cancelResolve := context.WithTimeout(context.Background(), netpolicy.ResolveTimeout)
	addr, err := rt.policy.ResolveAllowed(resolveCtx, host)
	cancelResolve()
	if err != nil {
		if errors.Is(err, netpolicy.ErrDestinationDenied) {
			_, _ = c.Write([]byte("ERR destination_denied\n"))
		} else {
			_, _ = c.Write([]byte("ERR dial_failed\n"))
		}
		return
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	remoteConn, err := dialer.Dial("tcp", net.JoinHostPort(addr.String(), portStr))
	if err != nil {
		_, _ = c.Write([]byte("ERR dial_failed\n"))
		return
	}
	defer remoteConn.Close()

	if _, err := c.Write([]byte("OK\n")); err != nil {
		return
	}

	client := &idleConn{Conn: c, idle: relayIdleTimeout}
	upstream := &idleConn{Conn: remoteConn, idle: relayIdleTimeout}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, br)
		if tc, ok := remoteConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

// idleConn refreshes the read deadline before every read so an abandoned
// relayed connection does not hold a goroutine and file descriptor forever.
type idleConn struct {
	net.Conn
	idle time.Duration
}

func (c *idleConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(c.idle))
	return c.Conn.Read(p)
}

// handleRawTunnelConn upgrades an authenticated UPN2 connection into a raw IPv4
// tunnel: the server assigns a VPN address, NATs client packets to the internet
// and relays return traffic back over the same TCP stream.
func (rt *tunnelRuntime) handleRawTunnelConn(c net.Conn, br *bufio.Reader, parts []string, remote string) {
	if len(parts) != 3 && len(parts) != 4 {
		_, _ = c.Write([]byte("ERR invalid_header\n"))
		return
	}
	peerID, clientID := parts[1], parts[2]
	authToken := ""
	if len(parts) == 4 {
		authToken = parts[3]
	}
	if !rt.authorize(c, remote, peerID, clientID, authToken) {
		return
	}
	defer rt.releasePeer()
	rawSrv, err := rt.getRaw()
	if err != nil {
		log.Printf("warning: raw tunnel unavailable: %v", err)
		_, _ = c.Write([]byte("ERR tunnel_unavailable\n"))
		return
	}
	ip, err := rawSrv.Reserve()
	if err != nil {
		_, _ = c.Write([]byte("ERR pool_exhausted\n"))
		return
	}
	defer rawSrv.Release(ip)

	mtu, dns := rawSrv.Info()
	reply := fmt.Sprintf("OK %s %d %s\n", servervpn.FormatIPv4(ip), mtu, dns)
	if _, err := c.Write([]byte(reply)); err != nil {
		return
	}
	log.Printf("upnd raw tunnel client %s connected as %s", clientID, servervpn.FormatIPv4(ip))
	rawSrv.Handle(c, br, ip)
	log.Printf("upnd raw tunnel client %s disconnected", clientID)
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
	return "1.1.1.1"
}

// usableDNSResolvers returns every usable public resolver in configured order.
// These are the upstreams of the in-tunnel DNS proxy that upnd runs on the
// tunnel gateway address. When fewer than two are configured, public fallbacks
// (1.1.1.1, 9.9.9.9) are appended so one dead resolver cannot break DNS for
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
	for _, fallback := range []string{"1.1.1.1", "9.9.9.9"} {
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
	clientsPath := filepath.Join(filepath.Dir(cfgPath), "clients.json")
	tlsCfg, err := serverTLSConfig(cfg)
	if err != nil {
		log.Printf("error: TLS is required for every tunnel listener but could not be configured: %v", err)
		return
	}
	if strings.TrimSpace(cfg.ServerPeerID) == "" {
		log.Printf("warning: server_peer_id is empty; any peer id will be accepted")
	}

	policy, perr := netpolicy.New(cfg.AllowPrivateTargets, cfg.AllowedTargetCIDRs)
	if perr != nil {
		log.Printf("warning: invalid egress policy in %s: %v; enforcing public-only destinations", cfgPath, perr)
		policy = netpolicy.StrictPolicy()
	}

	subnet := strings.TrimSpace(cfg.IPv4Subnet)
	if subnet == "" {
		subnet = servervpn.DefaultTunnelSubnet
	}
	upstreams := usableDNSResolvers(cfg.DNSResolvers)
	vpnCfg := servervpn.Config{
		Interface:    "upn-srv0",
		Subnet:       subnet,
		MTU:          int(cfg.MTU),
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
	handshakes := make(chan struct{}, maxHandshakeConcurrency)
	peers := make(chan struct{}, maxPeers)

	listenTCP := func(port uint16, label string, allowRaw bool) {
		addr := fmt.Sprintf("0.0.0.0:%d", port)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			log.Printf("warning: failed to listen %s TCP on %s: %v", label, addr, err)
			return
		}
		mode := "WSS only"
		if allowRaw {
			mode = "WSS + UPN1/UPN2 over TLS"
		}
		log.Printf("upnd server listening %s TLS on %s (%s, max_peers=%d)", label, addr, mode, maxPeers)
		rt := &tunnelRuntime{
			expectedPeerID: cfg.ServerPeerID,
			clients:        clients,
			getRaw:         getRaw,
			policy:         policy,
			allowRaw:       allowRaw,
			limiter:        limiter,
			handshakes:     handshakes,
			peers:          peers,
		}
		go serveTunnelListener(ln, rt, tlsCfg)
	}

	if cfg.QuicPort != nil && *cfg.QuicPort > 0 {
		listenTCP(*cfg.QuicPort, "primary", true)
	}
	if cfg.TcpTlsPort != nil && *cfg.TcpTlsPort > 0 {
		listenTCP(*cfg.TcpTlsPort, "tcp_tls", true)
	}
	if cfg.WsPort != nil && *cfg.WsPort > 0 {
		listenTCP(*cfg.WsPort, "ws_tls", false)
	}
	if cfg.RelayPort != nil && *cfg.RelayPort > 0 {
		listenTCP(*cfg.RelayPort, "relay", true)
	}

	// WebRTC UDP listener(s): enabled by webrtc_port, alongside the legacy
	// TLS listeners above.
	startWebrtcListeners(cfg, cfgPath, getRaw, policy, upstreams, clients, limiter, maxPeers)
}

// bufferedConn preserves bytes already buffered while peeking for the HTTP
// WebSocket upgrade request.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func certHost(cfg serverFileConfig) string {
	if host := strings.TrimSpace(cfg.Domain); host != "" {
		return host
	}
	if ep := strings.TrimSpace(cfg.PublicEndpoint); ep != "" {
		if host, _, err := net.SplitHostPort(ep); err == nil && host != "" {
			return host
		}
		return strings.Trim(ep, "[]")
	}
	return "upn.local"
}

// generateSelfSigned creates a persistent self-signed certificate and private
// key at the configured paths. It is only called when neither file exists, so
// the server key (and therefore the profile's server_pin) stays stable across
// restarts.
func generateSelfSigned(certFile, keyFile, host string) (tls.Certificate, error) {
	if err := os.MkdirAll(filepath.Dir(certFile), 0o750); err != nil {
		return tls.Certificate{}, err
	}
	if err := os.MkdirAll(filepath.Dir(keyFile), 0o750); err != nil {
		return tls.Certificate{}, err
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := writeFileAtomic(keyFile, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, err
	}
	if err := writeFileAtomic(certFile, certPEM, 0o644); err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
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

func writeServerPin(certFile, pin string) error {
	path := filepath.Join(filepath.Dir(certFile), "server.pin")
	return writeFileAtomic(path, []byte(pin+"\n"), 0o644)
}

// serverTLSConfig loads the configured certificate pair or creates one once
// and persists it, then derives the SPKI pin that clients store as
// server_pin. Every listener requires TLS, so a failure here disables the
// listeners instead of falling back to plaintext.
func serverTLSConfig(cfg serverFileConfig) (*tls.Config, error) {
	base := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	}
	certFile := strings.TrimSpace(cfg.TLSCertPath)
	keyFile := strings.TrimSpace(cfg.TLSKeyPath)
	if certFile == "" {
		certFile = "/etc/upn/certs/fullchain.pem"
	}
	if keyFile == "" {
		keyFile = "/etc/upn/certs/privkey.pem"
	}
	host := certHost(cfg)

	var cert tls.Certificate
	loaded, err := tls.LoadX509KeyPair(certFile, keyFile)
	switch {
	case err == nil:
		cert = loaded
	case errors.Is(err, fs.ErrNotExist) && missingFile(certFile) && missingFile(keyFile):
		cert, err = generateSelfSigned(certFile, keyFile, host)
		if err != nil {
			return nil, fmt.Errorf("generate self-signed TLS certificate at %s: %w", certFile, err)
		}
		log.Printf("upnd created persistent self-signed TLS certificate for %s at %s", host, certFile)
	default:
		return nil, fmt.Errorf("load TLS certificate %s / %s: %w", certFile, keyFile, err)
	}
	leaf := cert.Leaf
	if leaf == nil && len(cert.Certificate) > 0 {
		leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("parse TLS certificate %s: %w", certFile, err)
		}
	}
	if leaf == nil {
		return nil, fmt.Errorf("TLS certificate %s has no leaf certificate", certFile)
	}
	pin, err := transport.CertPin(leaf)
	if err != nil {
		return nil, fmt.Errorf("compute server key pin: %w", err)
	}
	if err := writeServerPin(certFile, pin); err != nil {
		log.Printf("warning: cannot write server pin file next to %s: %v", certFile, err)
	} else {
		log.Printf("upnd server pin written to %s", filepath.Join(filepath.Dir(certFile), "server.pin"))
	}
	log.Printf("upnd TLS certificate %s valid until %s; server_pin=%s", certFile, leaf.NotAfter.UTC().Format(time.RFC3339), pin)
	base.Certificates = []tls.Certificate{cert}
	return base, nil
}

func missingFile(path string) bool {
	_, err := os.Stat(path)
	return errors.Is(err, fs.ErrNotExist)
}

// serveTunnelListener accepts connections on a TLS tunnel port.
func serveTunnelListener(ln net.Listener, rt *tunnelRuntime, tlsCfg *tls.Config) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("upnd accept error: %v", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go rt.handleAccepted(conn, tlsCfg)
	}
}

// handleAccepted enforces the listener protocol: TLS is mandatory, then the
// decrypted stream is either a WebSocket upgrade (WSS) or, on listeners that
// allow it, a raw UPN1/UPN2 stream inside TLS. Plaintext connections are
// dropped without a response.
func (rt *tunnelRuntime) handleAccepted(raw net.Conn, tlsCfg *tls.Config) {
	ip := remoteIP(raw.RemoteAddr())
	if rt.handshakes != nil {
		select {
		case rt.handshakes <- struct{}{}:
			defer func() { <-rt.handshakes }()
		case <-time.After(handshakeTimeout):
			log.Printf("upnd rejecting %s: handshake capacity exhausted", ip)
			_ = raw.Close()
			return
		}
	}
	if rt.limiter != nil && !rt.limiter.allow(ip) {
		log.Printf("upnd rate limited connection from %s", ip)
		_ = raw.Close()
		return
	}
	_ = raw.SetReadDeadline(time.Now().Add(handshakeTimeout))
	br := bufio.NewReader(raw)
	peek, err := br.Peek(4)
	if err != nil {
		_ = raw.Close()
		return
	}
	if peek[0] != 0x16 {
		log.Printf("upnd rejected non-TLS connection from %s", ip)
		_ = raw.Close()
		return
	}
	tlsConn := tls.Server(&bufferedConn{Conn: raw, r: br}, tlsCfg)
	_ = tlsConn.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := tlsConn.Handshake(); err != nil {
		log.Printf("upnd TLS handshake failed from %s: %v", ip, err)
		_ = raw.Close()
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})
	tbr := bufio.NewReader(tlsConn)
	_ = tlsConn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	peek2, err := tbr.Peek(4)
	if err != nil {
		_ = raw.Close()
		return
	}
	_ = tlsConn.SetReadDeadline(time.Time{})
	if string(peek2) == "GET " {
		rt.serveWebSocketUpgrade(tlsConn, tbr, ip)
		return
	}
	if !rt.allowRaw {
		log.Printf("upnd rejected non-WebSocket TLS stream from %s on a WebSocket-only listener", ip)
		_ = raw.Close()
		return
	}
	rt.handleTunnelConn(&bufferedConn{Conn: tlsConn, r: tbr}, ip)
}

func (rt *tunnelRuntime) serveWebSocketUpgrade(c net.Conn, br *bufio.Reader, ip string) {
	_ = c.SetReadDeadline(time.Now().Add(handshakeTimeout))
	req, err := http.ReadRequest(br)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil || !websocket.IsWebSocketUpgrade(req) {
		_ = c.Close()
		return
	}
	wsc, err := wsconn.Upgrade(c, br, req)
	if err != nil {
		log.Printf("upnd websocket upgrade failed from %s: %v", ip, err)
		_ = c.Close()
		return
	}
	rt.handleTunnelConn(wsc, ip)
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
	importProfile := flag.String("import-profile", "", "Import a upn:// (v1) or upn://v2 profile URI into the profile store and exit")
	profilePassword := flag.String("profile-password", os.Getenv("UPN_PROFILE_PASSWORD"), "Password for -import-profile (or UPN_PROFILE_PASSWORD)")
	addClient := flag.String("add-client", "", "Server mode: add a client to clients.json and print its upn://v2 profile URI, then exit (requires -server-config and -profile-password)")
	flag.Parse()

	setupLogging()
	log.Printf("upnd %s starting (socket=%s token=%s)", CoreVersion, *socketPath, *tokenPath)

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
		if err := enrollClient(*serverConfigPath, *addClient, *profilePassword, os.Stdout); err != nil {
			log.Fatalf("add client: %v", err)
		}
		return
	}

	tok, err := ipc.LoadOrCreateToken(*tokenPath)
	if err != nil {
		log.Fatalf("failed to initialize IPC token: %v", err)
	}

	if *serverConfigPath != "" {
		startServerListeners(*serverConfigPath)
	}

	ctrl := controller.NewController()
	srv := ipc.NewServer(ctrl, tok, CoreVersion)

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
