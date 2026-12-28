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
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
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
	"github.com/upn-network/upn/core/go/internal/servervpn"
	"github.com/upn-network/upn/core/go/internal/wsconn"
)

const CoreVersion = "1.0.0"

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
}

type clientRecord struct {
	ClientID        string `json:"client_id"`
	AuthTokenSHA256 string `json:"auth_token_sha256,omitempty"`
	Revoked         bool   `json:"revoked"`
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

// authorized reports whether clientID belongs to an active client and, when
// the enrollment record carries a bound auth token hash, whether the presented
// token matches it. Records created before token binding was introduced have
// no hash and keep accepting their client ID so existing deployments do not
// break during rollout.
func authorized(clientsPath, clientID, presentedToken string) bool {
	if clientID == "" || len(clientID) > 128 {
		return false
	}
	recs, err := loadClientRecords(clientsPath)
	if err != nil {
		return false
	}
	for _, r := range recs {
		if subtle.ConstantTimeCompare([]byte(r.ClientID), []byte(clientID)) != 1 {
			continue
		}
		if r.Revoked {
			return false
		}
		want := strings.ToLower(strings.TrimSpace(r.AuthTokenSHA256))
		if want == "" {
			return true
		}
		if !validAuthToken(presentedToken) {
			return false
		}
		sum := sha256.Sum256([]byte(presentedToken))
		return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(want)) == 1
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

func handleServerTunnelConn(c net.Conn, expectedPeerID, clientsPath string, getRaw rawTunnelGetter, policy netpolicy.Policy) {
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}
	parts := strings.Fields(strings.TrimSpace(line))
	if len(parts) == 0 {
		_, _ = c.Write([]byte("ERR invalid_header\n"))
		return
	}
	if parts[0] == "UPN2" {
		handleRawTunnelConn(c, br, parts, expectedPeerID, clientsPath, getRaw)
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
	if !peerMatches(expectedPeerID, peerID) {
		_, _ = c.Write([]byte("ERR invalid_peer\n"))
		return
	}
	if !authorized(clientsPath, clientID, authToken) {
		_, _ = c.Write([]byte("ERR unauthorized_client\n"))
		return
	}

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
	addr, err := policy.ResolveAllowed(resolveCtx, host)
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
	remote, err := dialer.Dial("tcp", net.JoinHostPort(addr.String(), portStr))
	if err != nil {
		_, _ = c.Write([]byte("ERR dial_failed\n"))
		return
	}
	defer remote.Close()

	if _, err := c.Write([]byte("OK\n")); err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(remote, br)
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(c, remote)
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

// handleRawTunnelConn upgrades an authenticated UPN2 connection into a raw IPv4
// tunnel: the server assigns a VPN address, NATs client packets to the internet
// and relays return traffic back over the same TCP stream.
func handleRawTunnelConn(c net.Conn, br *bufio.Reader, parts []string, expectedPeerID, clientsPath string, getRaw rawTunnelGetter) {
	if len(parts) != 3 && len(parts) != 4 {
		_, _ = c.Write([]byte("ERR invalid_header\n"))
		return
	}
	peerID, clientID := parts[1], parts[2]
	authToken := ""
	if len(parts) == 4 {
		authToken = parts[3]
	}
	if !peerMatches(expectedPeerID, peerID) {
		_, _ = c.Write([]byte("ERR invalid_peer\n"))
		return
	}
	if !authorized(clientsPath, clientID, authToken) {
		_, _ = c.Write([]byte("ERR unauthorized_client\n"))
		return
	}
	rawSrv, err := getRaw()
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
	tlsCfg := serverTLSConfig(cfg)

	policy, perr := netpolicy.New(cfg.AllowPrivateTargets, cfg.AllowedTargetCIDRs)
	if perr != nil {
		log.Printf("warning: invalid egress policy in %s: %v; enforcing public-only destinations", cfgPath, perr)
		policy = netpolicy.StrictPolicy()
	}

	vpnCfg := servervpn.Config{
		Interface: "upn-srv0",
		Subnet:    cfg.IPv4Subnet,
		MTU:       int(cfg.MTU),
		Policy:    policy,
	}
	if len(cfg.DNSResolvers) > 0 {
		vpnCfg.DNS = cfg.DNSResolvers[0]
	}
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

	listenTCP := func(port uint16, label string) {
		addr := fmt.Sprintf("0.0.0.0:%d", port)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			log.Printf("warning: failed to listen %s TCP on %s: %v", label, addr, err)
			return
		}
		log.Printf("upnd server listening %s TCP/WebSocket/WSS on %s", label, addr)
		go serveTunnelListener(ln, cfg.ServerPeerID, clientsPath, getRaw, policy, tlsCfg)
	}

	if cfg.QuicPort != nil && *cfg.QuicPort > 0 {
		listenTCP(*cfg.QuicPort, "primary")
	}
	if cfg.TcpTlsPort != nil && *cfg.TcpTlsPort > 0 {
		listenTCP(*cfg.TcpTlsPort, "tcp_tls")
	}
	if cfg.WsPort != nil && *cfg.WsPort > 0 {
		listenTCP(*cfg.WsPort, "ws_tls")
	}
	if cfg.RelayPort != nil && *cfg.RelayPort > 0 {
		listenTCP(*cfg.RelayPort, "relay")
	}
}

// bufferedConn preserves bytes already buffered while peeking for the HTTP
// WebSocket upgrade request.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// serverTLSConfig loads the configured certificate pair or generates a
// self-signed certificate so WSS (TLS WebSocket) works out of the box.
func serverTLSConfig(cfg serverFileConfig) *tls.Config {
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
	if cert, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
		base.Certificates = []tls.Certificate{cert}
		log.Printf("upnd TLS enabled with certificate %s", certFile)
		return base
	}
	host := strings.TrimSpace(cfg.Domain)
	if host == "" || host == strings.TrimSpace(cfg.PublicEndpoint) {
		host = strings.TrimSpace(cfg.PublicEndpoint)
	}
	if host == "" {
		host = "upn.local"
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Printf("warning: TLS key generation failed: %v", err)
		return nil
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		log.Printf("warning: TLS serial generation failed: %v", err)
		return nil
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
		log.Printf("warning: TLS certificate generation failed: %v", err)
		return nil
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	if leaf, err := x509.ParseCertificate(der); err == nil {
		cert.Leaf = leaf
	}
	base.Certificates = []tls.Certificate{cert}
	log.Printf("upnd TLS enabled with generated self-signed certificate for %s", host)
	return base
}

// serveTunnelListener accepts connections on a TCP tunnel port. Plain UPN1/UPN2,
// plain WebSocket (ws://) and TLS WebSocket (wss://) share the same port; the
// first byte decides which protocol is used.
func serveTunnelListener(ln net.Listener, expectedPeerID, clientsPath string, getRaw rawTunnelGetter, policy netpolicy.Policy, tlsCfg *tls.Config) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleAcceptedTunnelConn(conn, expectedPeerID, clientsPath, getRaw, policy, tlsCfg)
	}
}

func handleAcceptedTunnelConn(c net.Conn, expectedPeerID, clientsPath string, getRaw rawTunnelGetter, policy netpolicy.Policy, tlsCfg *tls.Config) {
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	peek, err := br.Peek(4)
	if err != nil {
		_ = c.Close()
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	if peek[0] == 0x16 && tlsCfg != nil {
		conn := &bufferedConn{Conn: c, r: br}
		tlsConn := tls.Server(conn, tlsCfg)
		_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
		if err := tlsConn.Handshake(); err != nil {
			log.Printf("upnd TLS handshake failed: %v", err)
			_ = c.Close()
			return
		}
		_ = tlsConn.SetDeadline(time.Time{})
		serveWebSocketUpgrade(tlsConn, bufio.NewReader(tlsConn), expectedPeerID, clientsPath, getRaw, policy)
		return
	}
	if string(peek) == "GET " {
		serveWebSocketUpgrade(c, br, expectedPeerID, clientsPath, getRaw, policy)
		return
	}
	handleServerTunnelConn(&bufferedConn{Conn: c, r: br}, expectedPeerID, clientsPath, getRaw, policy)
}

func serveWebSocketUpgrade(c net.Conn, br *bufio.Reader, expectedPeerID, clientsPath string, getRaw rawTunnelGetter, policy netpolicy.Policy) {
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	req, err := http.ReadRequest(br)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil || !websocket.IsWebSocketUpgrade(req) {
		_ = c.Close()
		return
	}
	wsc, err := wsconn.Upgrade(c, br, req)
	if err != nil {
		log.Printf("upnd websocket upgrade failed: %v", err)
		_ = c.Close()
		return
	}
	handleServerTunnelConn(wsc, expectedPeerID, clientsPath, getRaw, policy)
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
	flag.Parse()

	setupLogging()
	log.Printf("upnd %s starting (socket=%s token=%s)", CoreVersion, *socketPath, *tokenPath)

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
