package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/webrtc"
)

// enrollServerConfig is server.json plus the fields only enrollment needs.
// serverFileConfig itself stays the daemon's view of the file.
type enrollServerConfig struct {
	serverFileConfig
	DisplayName string `json:"display_name"`
	IPv6Subnet  string `json:"ipv6_subnet"`
}

// enrollClient adds one client to <dir of server.json>/clients.json and prints
// a signed, password-encrypted upn://v2 profile URI for it to out.
//
// It is the server-side half of M4: the Rust terminal wizard shells out to
// `upnd -server-config ... -add-client <name> -profile-password ...` so the
// profile format, the Ed25519 signature and the WebRTC credential key stay in
// one implementation (the Go core). The auth token is shown only through the
// returned URI (encrypted with the operator's password).
func enrollClient(cfgPath, name, password string, expiresDays int, out io.Writer) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("client name is required")
	}
	if strings.ContainsAny(name, "\r\n\t") {
		return errors.New("client name must be a single line")
	}
	if password == "" {
		return errors.New("a profile password is required (-profile-password or UPN_PROFILE_PASSWORD)")
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return fmt.Errorf("read server config %s: %w", cfgPath, err)
	}
	var cfg enrollServerConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("parse server config %s: %w", cfgPath, err)
	}
	if cfg.WebrtcPort == nil || *cfg.WebrtcPort == 0 {
		return fmt.Errorf("server config %s has no webrtc_port; upn://v2 profiles need the WebRTC listener", cfgPath)
	}
	addr, err := resolvePublicIPv4(cfg.PublicEndpoint, cfg.Domain)
	if err != nil {
		return err
	}

	dir := filepath.Dir(cfgPath)
	certsDir := filepath.Join(dir, "certs")
	certPath := strings.TrimSpace(cfg.WebrtcDTLSCertPath)
	keyPath := strings.TrimSpace(cfg.WebrtcDTLSKeyPath)
	if certPath == "" {
		certPath = filepath.Join(certsDir, "webrtc_dtls_cert.pem")
	}
	if keyPath == "" {
		keyPath = filepath.Join(certsDir, "webrtc_dtls_key.pem")
	}
	// Same paths startWebrtcListeners uses, so the profile matches the running
	// daemon (the daemon reloads clients.json within a few seconds).
	dtlsIdent, err := webrtc.LoadOrCreateIdentity(certPath, keyPath, "upn-webrtc-server")
	if err != nil {
		return fmt.Errorf("load WebRTC DTLS identity: %w", err)
	}
	pinPath := filepath.Join(filepath.Dir(certPath), "webrtc.pin")
	if err := writeFileAtomic(pinPath, []byte(dtlsIdent.Fingerprint+"\n"), 0o644); err != nil {
		return fmt.Errorf("write WebRTC pin file: %w", err)
	}
	signIdent, err := webrtc.LoadOrCreateProfileIdentity(
		filepath.Join(certsDir, "identity_ed25519.key"),
		filepath.Join(certsDir, "identity_ed25519.pub"),
	)
	if err != nil {
		return fmt.Errorf("load upn://v2 signing identity: %w", err)
	}

	clientsPath := filepath.Join(dir, "clients.json")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// Review M15: serialize the read-modify-write so two concurrent
	// `upnd -add-client` runs cannot drop each other's client record.
	unlock, err := lockFile(clientsPath + ".lock")
	if err != nil {
		return fmt.Errorf("lock %s: %w", clientsPath, err)
	}
	defer unlock()
	records, err := readClientRecordMaps(clientsPath)
	if err != nil {
		return err
	}
	used := map[string]bool{}
	for _, rec := range records {
		var cidr string
		if rawCIDR, ok := rec["ipv4_cidr"]; ok {
			_ = json.Unmarshal(rawCIDR, &cidr)
		}
		if ip, _, err := net.ParseCIDR(strings.TrimSpace(cidr)); err == nil && ip.To4() != nil {
			used[ip.To4().String()] = true
		}
	}
	subnet := strings.TrimSpace(cfg.IPv4Subnet)
	if subnet == "" {
		subnet = "10.88.0.0/24"
	}
	ipv4, host, err := allocateClientIPv4(subnet, used)
	if err != nil {
		return err
	}
	ipv6Subnet := strings.TrimSpace(cfg.IPv6Subnet)
	if ipv6Subnet == "" {
		ipv6Subnet = "fd88::/64"
	}
	ipv6, err := clientIPv6(ipv6Subnet, host)
	if err != nil {
		return err
	}

	clientID := newUUIDv4()
	tokenBytes := make([]byte, 24)
	if _, err := rand.Read(tokenBytes); err != nil {
		return fmt.Errorf("generate auth token: %w", err)
	}
	authToken := hex.EncodeToString(tokenBytes)
	tokenSum := sha256.Sum256([]byte(authToken))
	credKey := hex.EncodeToString(webrtc.CredentialKey(authToken))
	now := time.Now().Unix()
	// Review M5: a client record can carry an expiry; the daemon refuses its
	// ufrags and key once it passes (webrtc.Registry.SetWithExpiry) and the
	// profile advertises the same expiry.
	var expiresAt int64
	if expiresDays > 0 {
		expiresAt = now + int64(expiresDays)*24*60*60
	}

	rec := map[string]any{
		"client_id":         clientID,
		"name":              name,
		"public_key":        "pk-" + clientID,
		"auth_token_sha256": hex.EncodeToString(tokenSum[:]),
		"credential_key":    credKey,
		"ipv4_cidr":         ipv4,
		"ipv6_cidr":         ipv6,
		"issued_at":         now,
		"expires_at":        expiresAt,
		"revoked":           false,
	}
	recRaw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	var recMap map[string]json.RawMessage
	if err := json.Unmarshal(recRaw, &recMap); err != nil {
		return err
	}
	records = append(records, recMap)
	encoded, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if err := writeFileAtomic(clientsPath, encoded, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", clientsPath, err)
	}

	payload, err := buildEnrollPayload(enrollPayloadInput{
		cfg:         cfg,
		addr:        addr,
		fingerprint: webrtc.FingerprintV2(dtlsIdent.Fingerprint),
		clientID:    clientID,
		name:        name,
		authToken:   authToken,
		ipv4CIDR:    ipv4,
		ipv6CIDR:    ipv6,
		now:         now,
		expiresAt:   expiresAt,
		subnet:      subnet,
	})
	if err != nil {
		return err
	}
	if err := config.SignV2Profile(&payload, signIdent.Private); err != nil {
		return fmt.Errorf("sign upn://v2 profile: %w", err)
	}
	uri, err := config.EncryptProfileV2(payload, password)
	if err != nil {
		return fmt.Errorf("encrypt upn://v2 profile: %w", err)
	}
	if _, err := io.WriteString(out, uri+"\n"); err != nil {
		return err
	}
	return nil
}

type enrollPayloadInput struct {
	cfg         enrollServerConfig
	addr        string
	fingerprint string
	clientID    string
	name        string
	authToken   string
	ipv4CIDR    string
	ipv6CIDR    string
	now         int64
	expiresAt   int64
	subnet      string
}

func buildEnrollPayload(in enrollPayloadInput) (config.V2ProfilePayload, error) {
	cfg := in.cfg
	ports := []uint16{*cfg.WebrtcPort}
	for _, p := range cfg.WebrtcAltPorts {
		if p != 0 && p != *cfg.WebrtcPort {
			ports = append(ports, p)
		}
	}
	endpoints := make([]config.WebRTCEndpoint, 0, len(ports))
	for _, p := range ports {
		endpoints = append(endpoints, config.WebRTCEndpoint{
			Transport:       config.V2TransportDirect,
			Address:         in.addr,
			Port:            int(p),
			DTLSFingerprint: in.fingerprint,
		})
	}
	display := strings.TrimSpace(cfg.DisplayName)
	if display == "" {
		display = "UPN Server"
	}
	dns := config.DNSDefaults{Mode: "custom"}
	for i, r := range cfg.DNSResolvers {
		r = strings.TrimSpace(r)
		if r == "" || net.ParseIP(r) == nil {
			continue
		}
		if i == 0 || dns.PrimaryV4 == "" {
			dns.PrimaryV4 = r
		} else if dns.SecondaryV4 == "" {
			dns.SecondaryV4 = r
		}
	}
	if dns.PrimaryV4 == "" {
		gw, err := gatewayOfSubnet(in.subnet)
		if err != nil {
			return config.V2ProfilePayload{}, err
		}
		dns.PrimaryV4 = gw
	}
	subnet, err := normalizeIPv4Subnet(in.subnet)
	if err != nil {
		return config.V2ProfilePayload{}, err
	}
	mtu := webrtc.ClampProfileMTU(int(cfg.MTU))
	return config.V2ProfilePayload{
		ProtocolVersion:       config.ProtocolVersionV2,
		ProfileID:             in.clientID,
		ProfileName:           fmt.Sprintf("%s (%s)", display, in.name),
		IssuedAt:              in.now,
		ExpiresAt:             in.expiresAt,
		ServerEndpoints:       endpoints,
		ServerIdentityEd25519: "", // filled by SignV2Profile
		ClientCredentials: config.V2ClientCredentials{
			ClientID:  in.clientID,
			AuthToken: in.authToken,
		},
		MTU: uint16(mtu),
		RoutingPolicy: config.RoutingPolicy{
			FullTunnel:   true,
			IncludeCIDRs: []string{"0.0.0.0/0"},
			ExcludeCIDRs: []string{},
		},
		DNSDefaults:  dns,
		VPNAddresses: config.VPNAddresses{IPv4CIDR: subnet, IPv6CIDR: in.ipv6CIDR},
	}, nil
}

// readClientRecordMaps reads clients.json as raw JSON objects so records
// written by the Rust wizard keep every field (name, public_key, ipv4_cidr,
// issued_at, ...) when a new client is appended.
func readClientRecordMaps(path string) ([]map[string]json.RawMessage, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return []map[string]json.RawMessage{}, nil
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return []map[string]json.RawMessage{}, nil
	}
	var recs []map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &recs); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if recs == nil {
		recs = []map[string]json.RawMessage{}
	}
	return recs, nil
}

// resolvePublicIPv4 turns server.json's public_endpoint (or domain) into the
// IPv4 literal a upn://v2 profile requires.
func resolvePublicIPv4(publicEndpoint, domain string) (string, error) {
	host := strings.TrimSpace(publicEndpoint)
	host = strings.TrimPrefix(host, "udp://")
	host = strings.TrimPrefix(host, "wss://")
	host = strings.TrimPrefix(host, "https://")
	host = strings.TrimPrefix(host, "tcp://")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		host = strings.TrimSpace(domain)
	}
	if host == "" {
		return "", errors.New("server config has no public_endpoint; upn://v2 profiles need the server's public IPv4 address")
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String(), nil
		}
		return "", fmt.Errorf("public_endpoint %q is IPv6; upn://v2 profiles carry IPv4 literals only", host)
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return "", fmt.Errorf("resolve public_endpoint %q: %w", host, err)
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4.String(), nil
		}
	}
	return "", fmt.Errorf("public_endpoint %q has no IPv4 address", host)
}

func normalizeIPv4Subnet(cidr string) (string, error) {
	ip, ipnet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil || ip.To4() == nil {
		return "", fmt.Errorf("invalid ipv4_subnet %q", cidr)
	}
	ones, bits := ipnet.Mask.Size()
	if bits != 32 || ones > 30 || ones < 8 {
		return "", fmt.Errorf("ipv4_subnet %q has no usable client addresses", cidr)
	}
	return ipnet.IP.To4().String() + "/" + strconv.Itoa(ones), nil
}

// subnetHostBounds returns the network address, the broadcast address and the
// number of usable host addresses (excluding network and broadcast).
func subnetHostBounds(cidr string) (net.IP, net.IP, uint32, error) {
	_, ipnet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil || ipnet.IP.To4() == nil {
		return nil, nil, 0, fmt.Errorf("invalid ipv4_subnet %q", cidr)
	}
	ones, bits := ipnet.Mask.Size()
	if bits != 32 || ones > 30 || ones < 8 {
		return nil, nil, 0, fmt.Errorf("ipv4_subnet %q has no usable client addresses", cidr)
	}
	base := ipnet.IP.To4()
	network := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	size := uint32(1) << (32 - ones)
	return base, u32ToIP(network + size - 1), size - 2, nil
}

func u32ToIP(v uint32) net.IP {
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).To4()
}

func gatewayOfSubnet(cidr string) (string, error) {
	network, _, _, err := subnetHostBounds(cidr)
	if err != nil {
		return "", err
	}
	v := uint32(network[0])<<24 | uint32(network[1])<<16 | uint32(network[2])<<8 | uint32(network[3])
	return u32ToIP(v + 1).String(), nil
}

// allocateClientIPv4 picks the lowest free host address, starting at the first
// host after the gateway (.1), and returns it in the same "<ip>/<prefix>" form
// the Rust wizard writes to clients.json, together with the host number.
func allocateClientIPv4(cidr string, used map[string]bool) (string, uint32, error) {
	network, _, usable, err := subnetHostBounds(cidr)
	if err != nil {
		return "", 0, err
	}
	_, ipnet, perr := net.ParseCIDR(strings.TrimSpace(cidr))
	if perr != nil {
		return "", 0, perr
	}
	ones, _ := ipnet.Mask.Size()
	base := uint32(network[0])<<24 | uint32(network[1])<<16 | uint32(network[2])<<8 | uint32(network[3])
	for host := uint32(2); host <= usable; host++ {
		ip := u32ToIP(base + host).String()
		if used[ip] {
			continue
		}
		return fmt.Sprintf("%s/%d", ip, ones), host, nil
	}
	return "", 0, fmt.Errorf("no free client address in %s", cidr)
}

func clientIPv6(cidr string, host uint32) (string, error) {
	_, ipnet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil || ipnet.IP.To4() != nil {
		return "", fmt.Errorf("invalid ipv6_subnet %q", cidr)
	}
	ones, bits := ipnet.Mask.Size()
	if bits != 128 || ones > 112 {
		return "", fmt.Errorf("ipv6_subnet %q is too small for per-client addresses", cidr)
	}
	ip := make(net.IP, 16)
	copy(ip, ipnet.IP.To16())
	// OR the host number into the low 32 bits of the prefix (0 for a /64).
	ip[12] |= byte(host >> 24)
	ip[13] |= byte(host >> 16)
	ip[14] |= byte(host >> 8)
	ip[15] |= byte(host)
	return ip.String() + "/" + strconv.Itoa(ones), nil
}

func newUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
