package mobile

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/desync"
)

// udpIPv4Packet builds an IPv4/UDP packet with a zero checksum (valid for
// IPv4) and the given payload.
func udpIPv4Packet(src, dst [4]byte, srcPort, dstPort int, payload []byte) []byte {
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], uint16(srcPort))
	binary.BigEndian.PutUint16(udp[2:4], uint16(dstPort))
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	pkt := ipv4Packet(src, dst, 1, nil)
	pkt = append(pkt[:20], udp...)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	// Recompute the header checksum with the checksum field cleared.
	pkt[10], pkt[11] = 0, 0
	binary.BigEndian.PutUint16(pkt[10:12], ipChecksum(pkt[:20]))
	return pkt
}

// hostNonLoopbackIPv4 returns a non-loopback IPv4 address of the host, which
// the Desync stack accepts as a destination (loopback destinations are
// dropped as martian packets). The test is skipped when the host has none.
func hostNonLoopbackIPv4(t *testing.T) net.IP {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatalf("interface addresses: %v", err)
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip4 := ipn.IP.To4()
		if ip4 == nil || ip4.IsLoopback() || ip4.IsUnspecified() || ip4.IsMulticast() || ip4.IsLinkLocalMulticast() {
			continue
		}
		return ip4
	}
	t.Skip("no non-loopback IPv4 address on this host")
	return nil
}

func TestDesyncTunDevice(t *testing.T) {
	sink := newSinkRecorder()
	dev := newDesyncTunDevice(sink, 1280)
	if got := dev.Name(); got != "tun0" {
		t.Fatalf("Name() = %q, want tun0", got)
	}

	// stack -> TUN: an IPv4 packet within the MTU reaches the sink with the
	// original bytes, even after the stack reuses its buffer.
	pkt := ipv4Packet([4]byte{10, 0, 0, 2}, [4]byte{1, 1, 1, 1}, 7, []byte("down"))
	want := append([]byte(nil), pkt...)
	if n, err := dev.Write(pkt); err != nil || n != len(pkt) {
		t.Fatalf("Write = %d, %v; want %d, nil", n, err, len(pkt))
	}
	for i := range pkt {
		pkt[i] = 0xff
	}
	got := sink.waitPacket(t, time.Second)
	if string(got) != string(want) {
		t.Fatalf("sink packet = %x, want %x", got, want)
	}

	// Non-IPv4 and oversized packets are dropped without an error.
	if n, err := dev.Write([]byte{0x60, 0, 0, 0}); err != nil || n != 4 {
		t.Fatalf("Write(non-IPv4) = %d, %v; want 4, nil", n, err)
	}
	big := ipv4Packet([4]byte{10, 0, 0, 2}, [4]byte{1, 1, 1, 1}, 8, make([]byte, 1280))
	if n, err := dev.Write(big); err != nil || n != len(big) {
		t.Fatalf("Write(oversized) = %d, %v; want %d, nil", n, err, len(big))
	}
	select {
	case extra := <-sink.ch:
		t.Fatalf("dropped packet reached the sink: %x", extra)
	case <-time.After(50 * time.Millisecond):
	}

	// TUN -> stack: SendTun queues the packet and Read returns it.
	up := ipv4Packet([4]byte{10, 0, 0, 2}, [4]byte{9, 9, 9, 9}, 9, []byte("up"))
	if err := dev.SendTun(up); err != nil {
		t.Fatalf("SendTun: %v", err)
	}
	buf := make([]byte, 2048)
	n, err := dev.Read(buf)
	if err != nil || n != len(up) || string(buf[:n]) != string(up) {
		t.Fatalf("Read = %d, %v (%x); want %d bytes of the queued packet", n, err, buf[:n], len(up))
	}

	// Close is idempotent; Read returns io.EOF and SendTun/Write fail.
	if err := dev.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := dev.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := dev.Read(buf); !errors.Is(err, io.EOF) {
		t.Fatalf("Read after Close = %v, want io.EOF", err)
	}
	if _, err := dev.Write(up); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write after Close = %v, want net.ErrClosed", err)
	}
	if err := dev.SendTun(up); !errors.Is(err, errDesyncClosed) {
		t.Fatalf("SendTun after Close = %v, want errDesyncClosed", err)
	}
}

func TestDesyncTunDeviceQueueIsBounded(t *testing.T) {
	dev := newDesyncTunDevice(nil, 1280)
	defer dev.Close()
	for i := 0; i < desyncTunQueueSize+44; i++ {
		pkt := ipv4Packet([4]byte{10, 0, 0, 2}, [4]byte{9, 9, 9, 9}, uint16(i), nil)
		if err := dev.SendTun(pkt); err != nil {
			t.Fatalf("SendTun %d: %v", i, err)
		}
	}
	buf := make([]byte, 2048)
	for i := 0; i < desyncTunQueueSize; i++ {
		n, err := dev.Read(buf)
		if err != nil {
			t.Fatalf("Read %d: %v", i, err)
		}
		if id := binary.BigEndian.Uint16(buf[4:6]); int(id) != i {
			t.Fatalf("Read %d returned packet id %d, want %d", i, id, i)
		}
		if n <= 0 {
			t.Fatalf("Read %d returned %d bytes", i, n)
		}
	}
	// The excess packets were dropped, so the next Read blocks.
	done := make(chan struct{})
	go func() {
		_, _ = dev.Read(buf)
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("Read returned after the queue was drained; excess packets were not dropped")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestDesyncProtectedDialer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	accepted := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.Close()
			close(accepted)
		}
	}()

	rec := &fdRecorder{}
	d := protectedDialer(rec, 2*time.Second, 30*time.Second)
	conn, err := d.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("protected dial: %v", err)
	}
	_ = conn.Close()
	if rec.count() == 0 {
		t.Fatal("Protect was not called for the socket")
	}
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("listener did not accept the protected connection")
	}

	// A rejecting Protector fails the dial before any traffic.
	bad := protectedDialer(failingProtector{}, 2*time.Second, 0)
	if _, err := bad.Dial("tcp", ln.Addr().String()); err == nil || !strings.Contains(err.Error(), "protect") {
		t.Fatalf("dial with rejecting protector = %v, want a protect error", err)
	}
}

func TestConnectDesyncRejectsInvalidInput(t *testing.T) {
	if _, err := ConnectDesync(nil, ""); !errors.Is(err, errNoDesyncConfig) {
		t.Fatalf("ConnectDesync(nil) = %v, want errNoDesyncConfig", err)
	}

	ev := &eventRecorder{}
	if _, err := ConnectDesync(&Config{Events: ev}, ""); !errors.Is(err, errNoDesyncProtector) {
		t.Fatalf("ConnectDesync without protector = %v, want errNoDesyncProtector", err)
	}
	if !ev.saw(StateError, StageConnectFailed) {
		t.Fatalf("no StateError/StageConnectFailed event for a missing protector: %+v", ev.all())
	}

	for _, badJSON := range []string{"{", `{"mode":"bogus"}`, `{"dns":"not-an-ip"}`, `{"dns":"::1"}`, `{"ttl":300}`} {
		ev := &eventRecorder{}
		if _, err := ConnectDesync(&Config{Protector: &fdRecorder{}, Events: ev}, badJSON); err == nil {
			t.Fatalf("ConnectDesync(%q) succeeded, want an error", badJSON)
		}
		if !ev.saw(StateError, StageConnectFailed) {
			t.Fatalf("ConnectDesync(%q): no StateError/StageConnectFailed event: %+v", badJSON, ev.all())
		}
	}
}

func TestConnectDesyncSessionLifecycle(t *testing.T) {
	// The stack drops loopback destinations as martian packets (like the
	// kernel does for packets arriving on an interface), so the test listens
	// on a local non-loopback address.
	dstIP := hostNonLoopbackIPv4(t)
	udpLn, err := net.ListenPacket("udp", net.JoinHostPort(dstIP.String(), "0"))
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer udpLn.Close()
	udpPort := udpLn.LocalAddr().(*net.UDPAddr).Port
	gotUDP := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 2048)
		_ = udpLn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if n, _, err := udpLn.ReadFrom(buf); err == nil {
			gotUDP <- append([]byte(nil), buf[:n]...)
		}
	}()

	prot := &fdRecorder{}
	ev := &eventRecorder{}
	sink := newSinkRecorder()
	cfg := &Config{Protector: prot, Events: ev, TunSink: sink, MTU: 1280}
	sess, err := ConnectDesync(cfg, `{"mode":"off"}`)
	if err != nil {
		t.Fatalf("ConnectDesync: %v", err)
	}
	if !ev.saw(StateDataPlaneOperational, "desync") {
		t.Fatalf("no StateDataPlaneOperational/desync event: %+v", ev.all())
	}

	// Info reports the state, the settings and the counters.
	var info desyncInfo
	if err := json.Unmarshal([]byte(sess.Info()), &info); err != nil {
		t.Fatalf("Info JSON: %v (%s)", err, sess.Info())
	}
	if info.State != "desync" || info.Mode != "off" || info.MTU != 1280 || info.DNS != desync.DefaultDNS {
		t.Fatalf("Info = %+v, want state=desync mode=off mtu=1280 dns=%s", info, desync.DefaultDNS)
	}
	if info.SplitMode != desync.DefaultSplitMode || info.TTL != int(desync.DefaultTTL) {
		t.Fatalf("Info defaults = %+v, want split_mode=%s ttl=%d", info, desync.DefaultSplitMode, desync.DefaultTTL)
	}

	// Config returns the normalized settings JSON.
	var gotCfg desync.Config
	if err := json.Unmarshal([]byte(sess.Config()), &gotCfg); err != nil {
		t.Fatalf("Config JSON: %v (%s)", err, sess.Config())
	}
	wantCfg := desync.Config{Mode: desync.ModeOff, SplitMode: desync.DefaultSplitMode, FakeSNI: desync.DefaultFakeSNI, TTL: desync.DefaultTTL, DNS: desync.DefaultDNS}
	if gotCfg != wantCfg {
		t.Fatalf("Config = %+v, want %+v", gotCfg, wantCfg)
	}

	// Invalid packets are dropped without an error.
	if err := sess.SendTun([]byte{0x60, 0, 0, 0}); err != nil {
		t.Fatalf("SendTun(non-IPv4) = %v, want nil", err)
	}
	if err := sess.SendTun(make([]byte, 1281)); err != nil {
		t.Fatalf("SendTun(oversized) = %v, want nil", err)
	}

	// A UDP datagram sent into the TUN reaches the local listener through a
	// protected socket.
	var dst [4]byte
	copy(dst[:], dstIP.To4())
	pkt := udpIPv4Packet([4]byte{10, 0, 0, 2}, dst, 40000, udpPort, []byte("ping"))
	if err := sess.SendTun(pkt); err != nil {
		t.Fatalf("SendTun(udp): %v", err)
	}
	select {
	case data := <-gotUDP:
		if string(data) != "ping" {
			t.Fatalf("UDP listener got %q, want ping", data)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the UDP datagram never reached the local listener through the Desync stack")
	}
	if prot.count() == 0 {
		t.Fatal("Protect was not called for the Desync stack's UDP socket")
	}

	// Close is idempotent, emits StateDisconnected once and stops SendTun.
	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := sess.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if n := ev.count(StateDisconnected); n != 1 {
		t.Fatalf("StateDisconnected emitted %d times, want 1: %+v", n, ev.all())
	}
	if !ev.saw(StateDisconnected, "disconnected") {
		t.Fatalf("StateDisconnected stage: %+v", ev.all())
	}
	if err := sess.SendTun(pkt); !errors.Is(err, errDesyncClosed) {
		t.Fatalf("SendTun after Close = %v, want errDesyncClosed", err)
	}
}

func TestDesyncConfigJSONHelpers(t *testing.T) {
	def := DefaultDesyncConfigJSON()
	var cfg desync.Config
	if err := json.Unmarshal([]byte(def), &cfg); err != nil {
		t.Fatalf("DefaultDesyncConfigJSON: %v (%s)", err, def)
	}
	if cfg.Mode != desync.ModeAuto || cfg.SplitMode != desync.DefaultSplitMode || cfg.FakeSNI != desync.DefaultFakeSNI || cfg.TTL != desync.DefaultTTL || cfg.DNS != desync.DefaultDNS {
		t.Fatalf("default Desync config = %+v", cfg)
	}
	if got, err := NormalizeDesyncConfigJSON(""); err != nil || got != def {
		t.Fatalf("NormalizeDesyncConfigJSON(\"\") = %q, %v; want %q", got, err, def)
	}
	got, err := NormalizeDesyncConfigJSON(`{"mode":" Fake ","fake_sni":" example.com ","dns":" 1.1.1.1 "}`)
	if err != nil {
		t.Fatalf("NormalizeDesyncConfigJSON: %v", err)
	}
	var norm desync.Config
	if err := json.Unmarshal([]byte(got), &norm); err != nil {
		t.Fatalf("normalized JSON: %v (%s)", err, got)
	}
	want := desync.Config{Mode: desync.ModeFake, SplitMode: desync.DefaultSplitMode, FakeSNI: "example.com", TTL: desync.DefaultTTL, DNS: "1.1.1.1"}
	if norm != want {
		t.Fatalf("normalized config = %+v, want %+v", norm, want)
	}
	for _, bad := range []string{"{", `{"mode":"bogus"}`, `{"split_mode":"sideways"}`, `{"fake_sni":"1.1.1.1"}`, `{"ttl":300}`, `{"dns":"not-an-ip"}`, `{"dns":"::1"}`, `{"dns":"9.9.9.9%eth0"}`} {
		if out, err := NormalizeDesyncConfigJSON(bad); err == nil {
			t.Fatalf("NormalizeDesyncConfigJSON(%q) = %q, want an error", bad, out)
		}
	}
}

func TestTestDesync(t *testing.T) {
	decode := func(s string) desyncTestResult {
		t.Helper()
		var res desyncTestResult
		if err := json.Unmarshal([]byte(s), &res); err != nil {
			t.Fatalf("TestDesync returned invalid JSON %q: %v", s, err)
		}
		return res
	}

	// Invalid settings are reported as ok=false with a detail.
	res := decode(TestDesync("{", "example.com", 443, 1000))
	if res.OK || res.Detail == "" {
		t.Fatalf("TestDesync(bad JSON) = %+v, want ok=false with detail", res)
	}
	res = decode(TestDesync(`{"dns":"nope"}`, "example.com", 443, 1000))
	if res.OK || res.Detail == "" {
		t.Fatalf("TestDesync(bad DNS) = %+v, want ok=false with detail", res)
	}
	// An out of range port is reported, not dialed.
	res = decode(TestDesync(`{"mode":"off"}`, "127.0.0.1", 70000, 1000))
	if res.OK || !strings.Contains(res.Detail, "port") {
		t.Fatalf("TestDesync(port 70000) = %+v, want ok=false with a port detail", res)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	host, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split listener address: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse listener port: %v", err)
	}

	// Production path: the self-signed certificate is rejected.
	res = decode(TestDesync(`{"mode":"off"}`, host, port, 5000))
	if res.OK || !strings.Contains(strings.ToLower(res.Detail), "certificate") {
		t.Fatalf("TestDesync(self-signed) = %+v, want ok=false with a certificate detail", res)
	}

	// With the test hook trusting the local certificate the handshake
	// succeeds and reports a round trip time. A tiny timeout is clamped up to
	// 1000 ms rather than failing immediately.
	prev := testDesyncTLSConfig
	testDesyncTLSConfig = func(string) *tls.Config { return &tls.Config{InsecureSkipVerify: true} }
	defer func() { testDesyncTLSConfig = prev }()
	res = decode(TestDesync(`{"mode":"off"}`, host, port, 1))
	if !res.OK || res.RTTMs < 1 || res.Detail == "" {
		t.Fatalf("TestDesync(test hook) = %+v, want ok=true rtt_ms>=1 with detail", res)
	}
	testDesyncTLSConfig = prev

	// An unreachable port fails fast within the timeout.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	start := time.Now()
	res = decode(TestDesync(`{"mode":"off"}`, "127.0.0.1", closedPort, 1500))
	elapsed := time.Since(start)
	if res.OK || res.Detail == "" {
		t.Fatalf("TestDesync(closed port) = %+v, want ok=false with detail", res)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("TestDesync(closed port) took %v, want a fast failure", elapsed)
	}
}
