package desynctun

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/upn-network/upn/core/go/internal/desync"
)

// Test addresses: the same pair the controller configures on the real adapter.
var (
	testClientAddr = tcpip.AddrFrom4([4]byte{198, 18, 0, 1})
	testRemoteAddr = tcpip.AddrFrom4([4]byte{198, 18, 0, 2})
)

// memDevice is an in-memory tunnel.Device. Packets injected with inject are
// returned by Read (device -> stack); packets written with Write are delivered
// on out (stack -> device).
type memDevice struct {
	name   string
	in     chan []byte
	out    chan []byte
	closed chan struct{}
	once   sync.Once
}

func newMemDevice(name string) *memDevice {
	return &memDevice{
		name:   name,
		in:     make(chan []byte, 256),
		out:    make(chan []byte, 256),
		closed: make(chan struct{}),
	}
}

func (d *memDevice) Name() string { return d.name }

// inject hands one packet to the reader of the device.
func (d *memDevice) inject(p []byte) {
	select {
	case d.in <- append([]byte(nil), p...):
	case <-d.closed:
	}
}

func (d *memDevice) Read(p []byte) (int, error) {
	select {
	case b := <-d.in:
		return copy(p, b), nil
	case <-d.closed:
		return 0, net.ErrClosed
	}
}

func (d *memDevice) Write(p []byte) (int, error) {
	select {
	case d.out <- append([]byte(nil), p...):
		return len(p), nil
	case <-d.closed:
		return 0, net.ErrClosed
	}
}

func (d *memDevice) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

// testClient is a second gVisor stack standing in for the applications on the
// host: its channel endpoint is wired to the Runner's memDevice in both
// directions, so a socket dialed on testClient crosses the Runner exactly like
// a socket of a real program crosses the TUN adapter.
type testClient struct {
	stk    *stack.Stack
	ep     *channel.Endpoint
	dev    *memDevice
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func newTestClient(t *testing.T, dev *memDevice) *testClient {
	t.Helper()
	stk := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ep := channel.New(256, 1280, "")
	if err := stk.CreateNIC(1, ep); err != nil {
		t.Fatalf("client CreateNIC: %v", err)
	}
	if err := stk.EnableNIC(1); err != nil {
		t.Fatalf("client EnableNIC: %v", err)
	}
	if err := stk.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: testClientAddr, PrefixLen: 30},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("client AddProtocolAddress: %v", err)
	}
	all, err := tcpip.NewSubnet(tcpip.AddrFrom4([4]byte{}), tcpip.MaskFrom("\x00\x00\x00\x00"))
	if err != nil {
		t.Fatalf("client subnet: %v", err)
	}
	stk.SetRouteTable([]tcpip.Route{{Destination: all, NIC: 1}})

	ctx, cancel := context.WithCancel(context.Background())
	c := &testClient{stk: stk, ep: ep, dev: dev, ctx: ctx, cancel: cancel}
	c.wg.Add(2)
	go c.pumpToDevice()
	go c.pumpFromDevice()
	t.Cleanup(c.close)
	return c
}

// pumpToDevice moves the packets testClient produced into the device.
func (c *testClient) pumpToDevice() {
	defer c.wg.Done()
	for {
		pkt := c.ep.ReadContext(c.ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		b := append([]byte(nil), view.AsSlice()...)
		view.Release()
		pkt.DecRef()
		c.dev.inject(b)
	}
}

// pumpFromDevice moves the packets the Runner wrote to the device into
// testClient.
func (c *testClient) pumpFromDevice() {
	defer c.wg.Done()
	for {
		select {
		case b := <-c.dev.out:
			pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
			c.ep.InjectInbound(ipv4.ProtocolNumber, pb)
			pb.DecRef()
		case <-c.ctx.Done():
			return
		}
	}
}

func (c *testClient) close() {
	c.cancel()
	c.ep.Close()
	c.wg.Wait()
}

func (c *testClient) dialTCP(t *testing.T, port uint16) *gonet.TCPConn {
	t.Helper()
	conn, err := gonet.DialTCP(c.stk, tcpip.FullAddress{Addr: testRemoteAddr, Port: port}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("client dial tcp %d: %v", port, err)
	}
	return conn
}

func (c *testClient) dialUDP(t *testing.T, port uint16) *gonet.UDPConn {
	t.Helper()
	conn, err := gonet.DialUDP(c.stk, nil, &tcpip.FullAddress{Addr: testRemoteAddr, Port: port}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("client dial udp %d: %v", port, err)
	}
	return conn
}

// tcpEchoServer echoes every byte back and records what it received.
type tcpEchoServer struct {
	addr string
	mu   sync.Mutex
	got  []byte
}

func startTCPEcho(t *testing.T) *tcpEchoServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s := &tcpEchoServer{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 32*1024)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						s.mu.Lock()
						s.got = append(s.got, buf[:n]...)
						s.mu.Unlock()
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return s
}

func (s *tcpEchoServer) received() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.got...)
}

func startUDPEcho(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	return pc.LocalAddr().String()
}

// waitFor polls cond until it holds or timeout passes.
func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// startRunner starts a Runner on a fresh memDevice and returns both.
func startRunner(t *testing.T, opts Options) (*Runner, *memDevice) {
	t.Helper()
	dev := newMemDevice("tuntest0")
	opts.Device = dev
	if opts.Logger == nil {
		opts.Logger = t.Logf
	}
	r, err := Start(opts)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r, dev
}

func TestStartRejectsBadOptions(t *testing.T) {
	if _, err := Start(Options{}); err == nil {
		t.Error("Start without a device succeeded")
	}
	dev := newMemDevice("tuntest0")
	if _, err := Start(Options{Device: dev, Config: desync.Config{Mode: "bogus"}}); err == nil {
		t.Error("Start with an invalid config succeeded")
	}
	_ = dev.Close()
}

func TestTCPForwarding(t *testing.T) {
	srv := startTCPEcho(t)
	var tcpDials, udpDials atomic.Int32
	r, dev := startRunner(t, Options{
		MTU:    1280,
		Config: desync.DefaultConfig(),
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" {
				t.Errorf("Dial called with network %q", network)
			}
			if address != "198.18.0.2:443" {
				t.Errorf("Dial called with address %q, want the original destination 198.18.0.2:443", address)
			}
			tcpDials.Add(1)
			var nd net.Dialer
			return nd.DialContext(ctx, "tcp", srv.addr)
		},
		DialUDP: func(ctx context.Context, address string) (net.Conn, error) {
			udpDials.Add(1)
			return nil, errors.New("unexpected UDP dial")
		},
	})
	client := newTestClient(t, dev)

	conn := client.dialTCP(t, 443)
	defer conn.Close()

	hello, err := desync.BuildClientHello("example.com", []tls.CurveID{tls.X25519, tls.CurveP256})
	if err != nil {
		t.Fatalf("BuildClientHello: %v", err)
	}
	payload := append(hello.Raw(), []byte("payload after the ClientHello")...)
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("client write: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Errorf("echoed %d bytes differ from the %d bytes written", len(got), len(payload))
	}
	if tcpDials.Load() != 1 || udpDials.Load() != 0 {
		t.Errorf("dials: tcp=%d udp=%d, want tcp=1 udp=0", tcpDials.Load(), udpDials.Load())
	}

	// The upstream must have received the exact TLS-shaped stream, unchanged.
	waitFor(t, 2*time.Second, "upstream to receive the whole stream", func() bool {
		return len(srv.received()) >= len(payload)
	})
	if upstream := srv.received(); !bytes.Equal(upstream, payload) {
		t.Errorf("upstream received %d bytes that differ from the %d bytes the client wrote", len(upstream), len(payload))
	}
	if upstream := srv.received(); !bytes.HasPrefix(upstream, []byte{0x16, 0x03}) {
		t.Errorf("upstream stream does not start with a TLS handshake record: %x", upstream[:min(4, len(upstream))])
	}

	st := r.Stats()
	if st.ActiveConns != 1 {
		t.Errorf("ActiveConns = %d while the connection is open, want 1", st.ActiveConns)
	}
	if st.TxBytes != uint64(len(payload)) || st.RxBytes != uint64(len(payload)) {
		t.Errorf("bytes tx=%d rx=%d, want %d each", st.TxBytes, st.RxBytes, len(payload))
	}
	if st.DroppedQUIC != 0 {
		t.Errorf("DroppedQUIC = %d, want 0", st.DroppedQUIC)
	}

	_ = conn.Close()
	waitFor(t, 3*time.Second, "the connection to be released", func() bool {
		return r.Stats().ActiveConns == 0
	})
}

func TestRealDesyncDialerDisorder(t *testing.T) {
	srv := startTCPEcho(t)
	cfg := desync.Config{Mode: desync.ModeDisorder, SplitMode: "sni", FakeSNI: "example.com", TTL: desync.DefaultTTL}
	r, dev := startRunner(t, Options{
		Config: cfg,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != "198.18.0.2:443" {
				t.Errorf("Dial called with address %q", address)
			}
			var nd net.Dialer
			return nd.DialContext(ctx, "tcp", srv.addr)
		},
		DialUDP: func(ctx context.Context, address string) (net.Conn, error) {
			return nil, errors.New("unexpected UDP dial")
		},
	})
	client := newTestClient(t, dev)

	conn := client.dialTCP(t, 443)
	defer conn.Close()
	hello, err := desync.BuildClientHello("example.com", nil)
	if err != nil {
		t.Fatalf("BuildClientHello: %v", err)
	}
	payload := append(hello.Raw(), []byte("after-hello")...)
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("client write: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Error("the echoed stream differs from the stream written through the disorder dialer")
	}
	waitFor(t, 2*time.Second, "upstream to receive the whole stream", func() bool {
		return len(srv.received()) >= len(payload)
	})
	if upstream := srv.received(); !bytes.Equal(upstream, payload) {
		t.Error("the disorder dialer did not deliver the exact ClientHello stream to the upstream")
	}
	if st := r.Stats(); st.ActiveConns != 1 {
		t.Errorf("ActiveConns = %d, want 1", st.ActiveConns)
	}
}

func TestQUICFlowIsDropped(t *testing.T) {
	var udpDials atomic.Int32
	r, dev := startRunner(t, Options{
		Config: desync.DefaultConfig(),
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return nil, errors.New("unexpected TCP dial")
		},
		DialUDP: func(ctx context.Context, address string) (net.Conn, error) {
			udpDials.Add(1)
			return nil, errors.New("QUIC flow must not be dialed")
		},
	})
	client := newTestClient(t, dev)

	conn := client.dialUDP(t, 443)
	defer conn.Close()

	// A QUIC v1 Initial packet: long header form bit and fixed bit set.
	initial := []byte{0xc0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x00, 0x40, 0x00}
	if _, err := conn.Write(initial); err != nil {
		t.Fatalf("client write: %v", err)
	}
	// Nothing may come back: the flow is dropped, not answered.
	if err := conn.SetReadDeadline(time.Now().Add(400 * time.Millisecond)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	buf := make([]byte, 1500)
	if n, err := conn.Read(buf); err == nil {
		t.Fatalf("read %d bytes from a dropped QUIC flow", n)
	}
	waitFor(t, 2*time.Second, "the QUIC flow to be counted", func() bool {
		return r.Stats().DroppedQUIC == 1
	})
	if udpDials.Load() != 0 {
		t.Errorf("DialUDP called %d times for a QUIC flow, want 0", udpDials.Load())
	}

	// Further datagrams on the same flow are discarded without a new count.
	if _, err := conn.Write(initial); err != nil {
		t.Fatalf("client write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, err := conn.Read(buf); err == nil {
		t.Fatalf("read %d bytes from a dropped QUIC flow", n)
	}
	if got := r.Stats().DroppedQUIC; got != 1 {
		t.Errorf("DroppedQUIC = %d after a second datagram on the same flow, want 1", got)
	}
	if udpDials.Load() != 0 {
		t.Errorf("DialUDP called %d times, want 0", udpDials.Load())
	}
	_ = conn.Close()
	waitFor(t, 3*time.Second, "the dropped flow to be released", func() bool {
		return r.Stats().ActiveConns == 0
	})
}

func TestUDPRelayed(t *testing.T) {
	// UDP has no close handshake: a flow ends when it is idle for the timeout.
	oldIdle := udpIdleTimeout
	udpIdleTimeout = 3 * time.Second
	t.Cleanup(func() { udpIdleTimeout = oldIdle })

	echoAddr := startUDPEcho(t)
	var mu sync.Mutex
	var dialed []string
	r, dev := startRunner(t, Options{
		Config: desync.DefaultConfig(),
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return nil, errors.New("unexpected TCP dial")
		},
		DialUDP: func(ctx context.Context, address string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, address)
			mu.Unlock()
			var nd net.Dialer
			return nd.DialContext(ctx, "udp", echoAddr)
		},
	})
	client := newTestClient(t, dev)

	sendRecv := func(t *testing.T, conn *gonet.UDPConn, payload []byte) {
		t.Helper()
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("client write: %v", err)
		}
		if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatalf("set read deadline: %v", err)
		}
		buf := make([]byte, 1500)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("client read: %v", err)
		}
		if !bytes.Equal(buf[:n], payload) {
			t.Errorf("reply %q differs from the datagram %q", buf[:n], payload)
		}
	}

	// DNS: plain UDP, relayed to port 53.
	dns := client.dialUDP(t, 53)
	defer dns.Close()
	query := []byte("dns query payload")
	sendRecv(t, dns, query)

	// Port 443 whose first datagram is not a QUIC long header: relayed too.
	other := client.dialUDP(t, 443)
	defer other.Close()
	notQUIC := []byte{0x00, 0x01, 0x02, 0x03, 0x04}
	sendRecv(t, other, notQUIC)

	mu.Lock()
	gotDialed := append([]string(nil), dialed...)
	mu.Unlock()
	if len(gotDialed) != 2 || gotDialed[0] != "198.18.0.2:53" || gotDialed[1] != "198.18.0.2:443" {
		t.Errorf("DialUDP addresses = %v, want [198.18.0.2:53 198.18.0.2:443]", gotDialed)
	}
	st := r.Stats()
	if st.TxBytes < uint64(len(query)+len(notQUIC)) || st.RxBytes < uint64(len(query)+len(notQUIC)) {
		t.Errorf("bytes tx=%d rx=%d, want at least %d each", st.TxBytes, st.RxBytes, len(query)+len(notQUIC))
	}
	if st.DroppedQUIC != 0 {
		t.Errorf("DroppedQUIC = %d, want 0", st.DroppedQUIC)
	}
	if st.ActiveConns < 1 {
		t.Errorf("ActiveConns = %d with relayed flows open, want at least 1", st.ActiveConns)
	}
	_ = dns.Close()
	_ = other.Close()
	waitFor(t, 15*time.Second, "the idle flows to expire", func() bool {
		return r.Stats().ActiveConns == 0
	})
}

func TestCloseReleasesOpenFlows(t *testing.T) {
	srv := startTCPEcho(t)
	echoAddr := startUDPEcho(t)
	r, dev := startRunner(t, Options{
		Config: desync.DefaultConfig(),
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var nd net.Dialer
			return nd.DialContext(ctx, "tcp", srv.addr)
		},
		DialUDP: func(ctx context.Context, address string) (net.Conn, error) {
			var nd net.Dialer
			return nd.DialContext(ctx, "udp", echoAddr)
		},
	})
	client := newTestClient(t, dev)

	conn := client.dialTCP(t, 443)
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("client read: %v", err)
	}

	flow := client.dialUDP(t, 53)
	defer flow.Close()
	if _, err := flow.Write([]byte("query")); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	_ = flow.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := flow.Read(buf); err != nil {
		t.Fatalf("udp read: %v", err)
	}
	waitFor(t, 2*time.Second, "both flows to be active", func() bool {
		return r.Stats().ActiveConns == 2
	})

	done := make(chan error, 1)
	go func() { done <- r.Close() }()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("Close: %v", err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("Close did not return with open flows")
	}

	// The flows are gone on the client side as well.
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := conn.Read(buf); err == nil {
		t.Error("the TCP connection still delivers data after Close")
	}
	if got := r.Stats().ActiveConns; got != 0 {
		t.Errorf("ActiveConns = %d after Close, want 0", got)
	}
	// A second Close is a no-op.
	if err := r.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Errorf("second Close: %v", err)
	}
}

func TestIgnoresNonIPv4Packets(t *testing.T) {
	srv := startTCPEcho(t)
	_, dev := startRunner(t, Options{
		Config: desync.DefaultConfig(),
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var nd net.Dialer
			return nd.DialContext(ctx, "tcp", srv.addr)
		},
		DialUDP: func(ctx context.Context, address string) (net.Conn, error) {
			return nil, errors.New("unexpected UDP dial")
		},
	})
	client := newTestClient(t, dev)

	// An IPv6 packet, a truncated header and garbage: all dropped by the
	// device reader.
	ipv6 := make([]byte, 48)
	ipv6[0] = 0x60
	ipv6[6] = 17
	ipv6[7] = 64
	dev.inject(ipv6)
	dev.inject([]byte{0x45, 0x00})
	dev.inject([]byte("not an ip packet at all"))
	dev.inject(nil)

	// The runner is still healthy.
	conn := client.dialTCP(t, 443)
	defer conn.Close()
	if _, err := conn.Write([]byte("still alive")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, len("still alive"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(got) != "still alive" {
		t.Errorf("echo = %q", got)
	}
}

func TestIsQUICLongHeader(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want bool
	}{
		{"empty", nil, false},
		{"short header", []byte{0x40}, false},
		{"short header high bit clear", []byte{0x00}, false},
		{"initial", []byte{0xc0}, true},
		{"retry", []byte{0xf0}, true},
		{"handshake", []byte{0xe0}, true},
	}
	for _, tc := range cases {
		if got := isQUICLongHeader(tc.in); got != tc.want {
			t.Errorf("isQUICLongHeader(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}
