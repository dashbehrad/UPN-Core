//go:build linux

package servervpn

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/upn-network/upn/core/go/internal/netpolicy"
)

const (
	tunDevicePath = "/dev/net/tun"
	tunSetIFF     = 0x400454ca
	ifFFlagTun    = 0x0001
	ifFFlagNoPi   = 0x1000
)

// Config describes the server-side TUN device shared by every WebRTC tunnel
// session.
type Config struct {
	Interface string
	Subnet    string
	MTU       int
	// DNS is the legacy single resolver value; it is only used as an upstream
	// for the in-tunnel DNS proxy (and as the advertised DNS when the proxy is
	// disabled).
	DNS string
	// DNSUpstreams lists the resolvers the in-tunnel DNS proxy forwards to, in
	// order. The tunnel gateway address is what clients are told to use.
	DNSUpstreams []string
	// DisableDNSService turns off the in-tunnel DNS proxy and advertises DNS
	// instead of the gateway address.
	DisableDNSService bool
	// Policy limits which destinations client packets may reach. The zero
	// value permits public internet destinations only.
	Policy netpolicy.Policy
}

type tunDevice interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Close() error
}

// RawServer owns a shared L3 TUN device that NATs client IP packets to the
// internet. Each connected client is identified by its assigned IPv4 address.
type RawServer struct {
	cfg     Config
	policy  netpolicy.Policy
	tun     tunDevice
	tunMu   sync.Mutex
	dead    atomic.Bool
	gateway [4]byte
	// gatewayDNS is the gateway address rendered as text; it is advertised to
	// clients as their DNS server and answered by the in-tunnel DNS proxy.
	gatewayDNS   string
	dnsUpstreams []string
	dnsSem       chan struct{}
	// tcpDNS is the TCP DNS listener bound on the gateway address, nil when
	// it could not be started (review M4).
	tcpDNS       atomic.Pointer[dnsTCPListener]
	dnsTimeout   time.Duration
	dohTimeout   time.Duration
	dohEndpoints []string
	dohClient    *http.Client
	prefix       int
	poolFrom     uint32
	poolSize     uint32
	nextIP       uint32

	mu       sync.Mutex
	clients  map[[4]byte]*rawClient
	reserved map[[4]byte]bool

	// stats are the per-hop counters (see raw_stats.go).
	stats rawStats

	// hardening records what applyHardening applied (see raw_hardening_linux.go).
	hardening Hardening
}

type rawClient struct {
	send     chan []byte
	done     chan struct{}
	doneOnce sync.Once
	// dnsSem bounds this client's in-flight DNS queries (review L2).
	dnsSem chan struct{}
}

func New(cfg Config) (*RawServer, error) {
	if cfg.Interface == "" {
		cfg.Interface = "upn-srv0"
	}
	if cfg.MTU <= 0 {
		// 1280 is the tunnel MTU of upn://v2 profiles (webrtc.DefaultProfileMTU);
		// the TUN MTU must not exceed it or the server would forward packets a
		// client's TUN cannot accept.
		cfg.MTU = 1280
	}
	if cfg.DNS == "" {
		cfg.DNS = "1.1.1.1"
	}
	cfg.DNSUpstreams = normalizeDNSUpstreams(cfg.DNSUpstreams, cfg.DNS)
	if cfg.Subnet == "" {
		cfg.Subnet = DefaultTunnelSubnet
	}
	ip, ipnet, err := net.ParseCIDR(cfg.Subnet)
	if err != nil {
		return nil, fmt.Errorf("invalid subnet %q: %w", cfg.Subnet, err)
	}
	base4 := ip.To4()
	net4 := ipnet.IP.To4()
	if base4 == nil || net4 == nil {
		return nil, fmt.Errorf("subnet %q is not IPv4", cfg.Subnet)
	}
	ones, bits := ipnet.Mask.Size()
	if bits != 32 || ones > 30 {
		return nil, fmt.Errorf("subnet %q is too small", cfg.Subnet)
	}
	base := binary.BigEndian.Uint32(net4)
	size := uint32(1) << uint(32-ones)
	broadcast := base + size - 1
	gateway := base + 1
	poolFrom := base + 2
	poolLast := broadcast - 1
	if poolLast < poolFrom {
		return nil, fmt.Errorf("subnet %q has no usable client addresses", cfg.Subnet)
	}

	tun, err := createTun(cfg.Interface)
	if err != nil {
		return nil, err
	}
	s := &RawServer{
		cfg:        cfg,
		policy:     cfg.Policy,
		tun:        tun,
		prefix:     ones,
		poolFrom:   poolFrom,
		poolSize:   poolLast - poolFrom + 1,
		nextIP:     poolFrom,
		clients:    make(map[[4]byte]*rawClient),
		reserved:   make(map[[4]byte]bool),
		dnsSem:     make(chan struct{}, dnsMaxInflight),
		dnsTimeout: dnsDefaultTimeout,
		dohTimeout: dnsDefaultDoHTimeout,
		dohClient:  &http.Client{Timeout: dnsDefaultDoHTimeout},
	}
	binary.BigEndian.PutUint32(s.gateway[:], gateway)
	if !cfg.DisableDNSService {
		s.gatewayDNS = FormatIPv4(s.gateway)
	}

	if err := s.configure(gateway); err != nil {
		_ = tun.Close()
		return nil, err
	}
	s.startTCPDNS()
	go s.readLoop()
	return s, nil
}

func createTun(name string) (*os.File, error) {
	// Open the device through syscall.Open and wrap it with os.NewFile so the
	// fd stays in blocking mode. Letting os.OpenFile register the TUN fd with
	// Go's runtime poller can surface ErrNotPollable from epoll, which kills
	// the TUN read loop and silently drops all return traffic to clients.
	fd, err := syscall.Open(tunDevicePath, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", tunDevicePath, err)
	}
	var ifr struct {
		Name  [16]byte
		Flags uint16
		_     [22]byte
	}
	copy(ifr.Name[:], name)
	ifr.Flags = ifFFlagTun | ifFFlagNoPi
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(tunSetIFF), uintptr(unsafe.Pointer(&ifr)))
	runtime.KeepAlive(&ifr)
	if errno != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF %s: %w", name, errno)
	}
	return os.NewFile(uintptr(fd), tunDevicePath), nil
}

func runCmd(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	// ProtectSystem=strict leaves /run read-only in the systemd unit; keep the
	// xtables lock file inside the writable state directory (RuntimeDirectory=upn
	// creates it). Outside systemd (lab, container) that directory may not
	// exist, and the xtables tools then fail to create the lock file; fall
	// back to their default (/run/xtables.lock) in that case.
	if fi, err := os.Stat("/run/upn"); err == nil && fi.IsDir() {
		cmd.Env = append(os.Environ(), "XTABLES_LOCKFILE=/run/upn/xtables.lock")
	}
	out, err := cmd.CombinedOutput()
	trimmed := strings.TrimSpace(string(out))
	if err != nil {
		return trimmed, fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, trimmed)
	}
	return trimmed, nil
}

func (s *RawServer) configure(gateway uint32) error {
	gw := fmt.Sprintf("%d.%d.%d.%d", byte(gateway>>24), byte(gateway>>16), byte(gateway>>8), byte(gateway))
	addr := gw + "/" + strconv.Itoa(s.prefix)
	if _, err := runCmd("ip", "addr", "replace", addr, "dev", s.cfg.Interface); err != nil {
		return err
	}
	// Disable IPv6 on the interface before it is brought up. At the default
	// MTU of 1280 the kernel has IPv6 state for the interface (an MTU below
	// 1280 used to disable IPv6 implicitly), so bringing the link up would
	// otherwise let it assign an IPv6 link-local address and process router
	// advertisements. applyHardening re-checks and records the result.
	if ok, note := disableIPv6(s.cfg.Interface); !ok {
		log.Printf("upn: warning: IPv6 could not be disabled on %s before the link was brought up: %s", s.cfg.Interface, note)
	}
	if _, err := runCmd("ip", "link", "set", "dev", s.cfg.Interface, "mtu", strconv.Itoa(s.cfg.MTU), "up"); err != nil {
		return err
	}
	enableForwarding()
	s.setupNAT()
	h := s.applyHardening()
	s.mu.Lock()
	s.hardening = h
	s.mu.Unlock()
	if s.gatewayDNS != "" {
		log.Printf("upn: raw tunnel interface %s up (%s, mtu %d, in-tunnel DNS %s -> upstreams %v)", s.cfg.Interface, addr, s.cfg.MTU, s.gatewayDNS, s.dnsUpstreams)
	} else {
		log.Printf("upn: raw tunnel interface %s up (%s, mtu %d, dns %s)", s.cfg.Interface, addr, s.cfg.MTU, s.cfg.DNS)
	}
	return nil
}

func enableForwarding() {
	const path = "/proc/sys/net/ipv4/ip_forward"
	if raw, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(raw)) == "1" {
		return
	}
	if err := os.WriteFile(path, []byte("1\n"), 0o644); err != nil {
		log.Printf("upn: warning: cannot enable IPv4 forwarding via %s: %v", path, err)
	}
	if out, err := runCmd("sysctl", "-w", "net.ipv4.ip_forward=1"); err != nil {
		log.Printf("upn: warning: IPv4 forwarding is disabled and could not be enabled (%v %s); tunnel clients will connect but internet traffic will not flow", err, out)
	}
}

// legacyForwardRules are the broad FORWARD accepts older releases installed
// ("-s subnet -j ACCEPT" and "-d subnet -j ACCEPT" with no interface or
// state). They accept traffic on every interface, so they are removed before
// the scoped rules are added (review M20).
func legacyForwardRules(subnet string) [][]string {
	return [][]string{
		{"-s", subnet, "-j", "ACCEPT"},
		{"-d", subnet, "-j", "ACCEPT"},
	}
}

// iptablesForwardRules are the FORWARD rules for the tunnel interface: only
// packets arriving on the tunnel from the tunnel subnet, and only replies
// leaving through the tunnel for an established flow (review M20).
func iptablesForwardRules(iface, subnet string) [][]string {
	return [][]string{
		{"-i", iface, "-s", subnet, "-j", "ACCEPT"},
		{"-o", iface, "-d", subnet, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
	}
}

// nftForwardRules is the nftables equivalent of iptablesForwardRules.
func nftForwardRules(iface, subnet string) [][]string {
	return [][]string{
		{"iifname", iface, "ip", "saddr", subnet, "accept"},
		{"oifname", iface, "ip", "daddr", subnet, "ct", "state", "established,related", "accept"},
	}
}

func (s *RawServer) setupNAT() {
	subnet := s.cfg.Subnet
	iface := s.cfg.Interface
	if _, err := exec.LookPath("iptables"); err == nil {
		if _, err := runCmd("iptables", "-t", "nat", "-C", "POSTROUTING", "-s", subnet, "-j", "MASQUERADE"); err != nil {
			if _, err := runCmd("iptables", "-t", "nat", "-A", "POSTROUTING", "-s", subnet, "-j", "MASQUERADE"); err != nil {
				log.Printf("upn: warning: iptables masquerade failed: %v", err)
			}
		}
		// Drop the broad rules a previous release may have left behind.
		for _, rule := range legacyForwardRules(subnet) {
			for i := 0; i < 8; i++ {
				if _, err := runCmd("iptables", append([]string{"-D", "FORWARD"}, rule...)...); err != nil {
					break
				}
			}
		}
		for _, rule := range iptablesForwardRules(iface, subnet) {
			if _, err := runCmd("iptables", append([]string{"-C", "FORWARD"}, rule...)...); err != nil {
				if _, err := runCmd("iptables", append([]string{"-A", "FORWARD"}, rule...)...); err != nil {
					log.Printf("upn: warning: iptables forward rule %v failed: %v", rule, err)
				}
			}
		}
		return
	}
	if _, err := exec.LookPath("nft"); err == nil {
		_, _ = runCmd("nft", "add", "table", "ip", "upn_nat")
		_, _ = runCmd("nft", "add", "chain", "ip", "upn_nat", "post", "{ type nat hook postrouting priority srcnat ; }")
		_, _ = runCmd("nft", "flush", "chain", "ip", "upn_nat", "post")
		if _, err := runCmd("nft", "add", "rule", "ip", "upn_nat", "post", "ip", "saddr", subnet, "masquerade"); err != nil {
			log.Printf("upn: warning: nft masquerade failed: %v", err)
		}
		_, _ = runCmd("nft", "add", "table", "ip", "upn_forward")
		_, _ = runCmd("nft", "add", "chain", "ip", "upn_forward", "forward", "{ type filter hook forward priority filter ; }")
		_, _ = runCmd("nft", "flush", "chain", "ip", "upn_forward", "forward")
		for _, rule := range nftForwardRules(iface, subnet) {
			if _, err := runCmd("nft", append([]string{"add", "rule", "ip", "upn_forward", "forward"}, rule...)...); err != nil {
				log.Printf("upn: warning: nft forward rule %v failed: %v", rule, err)
			}
		}
		return
	}
	log.Printf("upn: warning: neither iptables nor nft found; NAT for %s is not configured", subnet)
}

const (
	// rawReadMaxFailures is how many consecutive read errors the tunnel read
	// loop tolerates before it gives up (review L8).
	rawReadMaxFailures = 5
	// rawReadRetryDelay is the base backoff between read retries; attempt n
	// sleeps n*rawReadRetryDelay.
	rawReadRetryDelay = 50 * time.Millisecond
)

func (s *RawServer) readLoop() {
	defer s.dead.Store(true)
	buf := make([]byte, 65535)
	fails := 0
	for {
		n, err := s.tun.Read(buf)
		if err != nil {
			if errors.Is(err, os.ErrClosed) {
				return
			}
			// A transient read error (EINTR, EAGAIN, a temporary allocation
			// failure) must not kill the data plane for every client. Retry
			// with backoff and give up only after rawReadMaxFailures
			// consecutive failures.
			fails++
			if fails >= rawReadMaxFailures {
				log.Printf("upn: raw tunnel read failed %d times in a row: %v (new tunnel clients will be rejected)", fails, err)
				return
			}
			log.Printf("upn: raw tunnel read error: %v (retrying %d/%d)", err, fails, rawReadMaxFailures)
			time.Sleep(time.Duration(fails) * rawReadRetryDelay)
			continue
		}
		fails = 0
		s.stats.tunRead.Add(1)
		if n > s.cfg.MTU {
			// The TUN MTU is the tunnel MTU, so the kernel should never hand
			// up a larger packet; drop it rather than queue something the
			// client's TUN cannot accept (and would have to fragment).
			s.stats.txOversize.Add(1)
			continue
		}
		if n < 20 || buf[0]>>4 != 4 {
			continue
		}
		var dst [4]byte
		copy(dst[:], buf[16:20])
		s.mu.Lock()
		c := s.clients[dst]
		s.mu.Unlock()
		if c == nil {
			s.stats.routeNoClient.Add(1)
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		select {
		case c.send <- pkt:
			s.stats.txQueued.Add(1)
		default:
			s.stats.txQueueDropped.Add(1)
		}
	}
}

// Reserve allocates a client IPv4 address and marks it as in use.
func (s *RawServer) Reserve() ([4]byte, error) {
	if s.dead.Load() {
		return [4]byte{}, errors.New("raw tunnel device is not readable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := uint32(0); i < s.poolSize; i++ {
		cand := s.poolFrom + ((s.nextIP - s.poolFrom + i) % s.poolSize)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], cand)
		if _, used := s.clients[b]; used {
			continue
		}
		if s.reserved[b] {
			continue
		}
		s.reserved[b] = true
		s.nextIP = s.poolFrom + ((cand - s.poolFrom + 1) % s.poolSize)
		return b, nil
	}
	return [4]byte{}, errors.New("no free client addresses")
}

// Release frees a previously reserved client address.
func (s *RawServer) Release(ip [4]byte) {
	s.mu.Lock()
	delete(s.reserved, ip)
	delete(s.clients, ip)
	s.mu.Unlock()
}

// AttachClientKeepLease delivers TUN packets addressed to ip to deliver and
// returns a cleanup function that detaches the deliver callback but leaves ip
// reserved, so a session that resumes within the listener's resume grace can
// attach to the same address. The lease is freed by Release once the grace
// expires.
func (s *RawServer) AttachClientKeepLease(ip [4]byte, deliver func([]byte)) func() {
	return s.attachClient(ip, deliver)
}

func (s *RawServer) attachClient(ip [4]byte, deliver func([]byte)) func() {
	c := &rawClient{
		send:   make(chan []byte, 512),
		done:   make(chan struct{}),
		dnsSem: make(chan struct{}, dnsMaxInflightPerClient),
	}
	s.mu.Lock()
	s.clients[ip] = c
	s.mu.Unlock()
	go func() {
		for {
			select {
			case pkt := <-c.send:
				s.stats.txDelivered.Add(1)
				deliver(pkt)
			case <-c.done:
				return
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			c.doneOnce.Do(func() { close(c.done) })
			s.mu.Lock()
			if cur, ok := s.clients[ip]; ok && cur == c {
				delete(s.clients, ip)
			}
			s.mu.Unlock()
		})
	}
}

// InjectClientPacket validates and writes an IPv4 packet received from the
// client that owns ip onto the shared TUN device.
func (s *RawServer) InjectClientPacket(ip [4]byte, pkt []byte) {
	s.mu.Lock()
	c := s.clients[ip]
	s.mu.Unlock()
	if c == nil {
		s.stats.rxNoClient.Add(1)
		return
	}
	_ = s.handleClientPacket(c, ip, pkt)
}

// handleClientPacket validates a packet received from the client that owns
// assigned. DNS queries addressed to the tunnel gateway are answered by the
// in-tunnel DNS proxy; every other packet must pass the source-address check
// and the egress policy before it is written to the shared TUN device.
func (s *RawServer) handleClientPacket(c *rawClient, assigned [4]byte, pkt []byte) error {
	s.stats.rxFrames.Add(1)
	s.stats.rxBytes.Add(uint64(len(pkt)))
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		s.stats.rxInvalid.Add(1)
		return nil
	}
	if len(pkt) > s.cfg.MTU {
		s.stats.rxOversize.Add(1)
		return nil
	}
	var src, dst [4]byte
	copy(src[:], pkt[12:16])
	copy(dst[:], pkt[16:20])
	if src != assigned {
		s.stats.rxSrcMismatch.Add(1)
		return nil
	}
	if s.tryHandleDNSQuery(c, assigned, pkt, dst) {
		s.stats.dnsQueries.Add(1)
		return nil
	}
	// TCP DNS to the gateway is served by the listener bound on the gateway
	// address (review M4): the packet is written to the TUN device so the
	// host TCP stack answers it. The egress policy is for destinations beyond
	// the tunnel and does not apply to the gateway itself.
	if s.isGatewayTCPDNS(pkt, dst) {
		s.stats.dnsQueries.Add(1)
		return s.writeTun(pkt)
	}

	// ICMP echo requests to the gateway are the client's in-tunnel data-plane
	// probe (webrtc.Session.Probe): the packet goes to the TUN device and the
	// kernel answers it from the gateway address. Like TCP DNS, the gateway is
	// not a destination beyond the tunnel, so the egress policy (which denies
	// private addresses unless allow_private_targets is set) does not apply.
	// Every other destination and every other ICMP type stays under it.
	if s.isGatewayICMPEcho(pkt, dst) {
		return s.writeTun(pkt)
	}
	if !s.acceptsClientPacket(pkt, assigned) {
		s.stats.rxPolicyDeny.Add(1)
		return nil
	}
	return s.writeTun(pkt)
}

// isGatewayICMPEcho reports whether pkt is an ICMP echo request (type 8,
// code 0) addressed to the tunnel gateway. That is the packet the client's
// in-tunnel probe sends from its lease to the gateway; the server writes it to
// the TUN device where the kernel's own stack answers it.
func (s *RawServer) isGatewayICMPEcho(pkt []byte, dst [4]byte) bool {
	if s.gatewayDNS == "" || dst != s.gateway {
		return false
	}
	if len(pkt) < 20 || pkt[0]>>4 != 4 || pkt[9] != 1 {
		return false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return false
	}
	return pkt[ihl] == 8 && pkt[ihl+1] == 0
}

// isGatewayTCPDNS reports whether pkt is TCP traffic to the gateway on port
// 53, the TCP DNS listener.
func (s *RawServer) isGatewayTCPDNS(pkt []byte, dst [4]byte) bool {
	if s.gatewayDNS == "" || dst != s.gateway || s.tcpDNS.Load() == nil {
		return false
	}
	if len(pkt) < 20 || pkt[0]>>4 != 4 || pkt[9] != 6 {
		return false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+4 {
		return false
	}
	return binary.BigEndian.Uint16(pkt[ihl+2:ihl+4]) == 53
}

// writeTun writes one validated packet to the shared TUN device and keeps the
// per-hop counters.
func (s *RawServer) writeTun(pkt []byte) error {
	s.tunMu.Lock()
	_, err := s.tun.Write(pkt)
	s.tunMu.Unlock()
	if err != nil {
		s.stats.tunWriteErr.Add(1)
	} else {
		s.stats.tunWritten.Add(1)
	}
	return err
}

// acceptsClientPacket enforces source-address validation (a client may only
// send packets from the address it was assigned) and the egress destination
// policy before a packet reaches the shared TUN device.
func (s *RawServer) acceptsClientPacket(pkt []byte, assigned [4]byte) bool {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return false
	}
	var src, dst [4]byte
	copy(src[:], pkt[12:16])
	copy(dst[:], pkt[16:20])
	if src != assigned {
		return false
	}
	return s.policy.AllowsAddr(netip.AddrFrom4(dst))
}

// Gateway returns the tunnel gateway address (the server's TUN address), which
// clients use as their DNS server and as the in-tunnel probe target.
func (s *RawServer) Gateway() string {
	if s.gatewayDNS != "" {
		return s.gatewayDNS
	}
	return FormatIPv4(s.gateway)
}

func (s *RawServer) Info() (int, string) {
	if s.gatewayDNS != "" {
		return s.cfg.MTU, s.gatewayDNS
	}
	return s.cfg.MTU, s.cfg.DNS
}

func (s *RawServer) Close() error {
	if l := s.tcpDNS.Load(); l != nil {
		l.close()
	}
	return s.tun.Close()
}

// FormatIPv4 renders a 4-byte address as dotted quad.
func FormatIPv4(b [4]byte) string {
	return net.IPv4(b[0], b[1], b[2], b[3]).String()
}
