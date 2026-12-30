package webrtc

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pion/dtls/v3/pkg/protocol/handshake"
	"github.com/upn-network/upn/core/go/internal/clienthello"
	"github.com/upn-network/upn/core/go/internal/dtlsmimic/fingerprints"
	"github.com/upn-network/upn/core/go/internal/dtlsmimic/mimicry"
	"github.com/upn-network/upn/core/go/internal/transportiface"
)

// The DTLS ClientHello mimicry (internal/dtlsmimic, adapted from
// Psiphon-Labs/covert-dtls) is compiled into every build since UPN 1.0 and
// is on by default with the "auto" profile; UPN_DTLS_CLIENTHELLO picks the
// browser family and the legacy UPN_WEBRTC_DTLS_MIMICRY=0 turns it off.
func TestMimicryEnvEnablesTransport(t *testing.T) {
	if !MimicryAvailable {
		t.Fatal("MimicryAvailable is false")
	}
	t.Setenv(clienthello.Env, "")
	t.Setenv(MimicryEnv, "")
	if tr := NewTransport(); !tr.Dial.DTLSMimicry || tr.ClientHelloProfile != clienthello.Auto {
		t.Fatalf("default transport: DTLSMimicry=%v profile=%q, want on/auto", tr.Dial.DTLSMimicry, tr.ClientHelloProfile)
	}
	t.Setenv(clienthello.Env, "chrome")
	if tr := NewTransport(); !tr.Dial.DTLSMimicry || tr.ClientHelloProfile != clienthello.Chrome {
		t.Fatalf("%s=chrome: DTLSMimicry=%v profile=%q", clienthello.Env, tr.Dial.DTLSMimicry, tr.ClientHelloProfile)
	}
	t.Setenv(clienthello.Env, "firefox")
	if tr := NewTransport(); !tr.Dial.DTLSMimicry || tr.ClientHelloProfile != clienthello.Firefox {
		t.Fatalf("%s=firefox: DTLSMimicry=%v profile=%q", clienthello.Env, tr.Dial.DTLSMimicry, tr.ClientHelloProfile)
	}
	t.Setenv(clienthello.Env, "off")
	if tr := NewTransport(); tr.Dial.DTLSMimicry || tr.ClientHelloProfile != clienthello.Off {
		t.Fatalf("%s=off: DTLSMimicry=%v profile=%q", clienthello.Env, tr.Dial.DTLSMimicry, tr.ClientHelloProfile)
	}
	t.Setenv(clienthello.Env, "auto")
	t.Setenv(MimicryEnv, "0")
	if tr := NewTransport(); tr.Dial.DTLSMimicry || tr.ClientHelloProfile != clienthello.Off {
		t.Fatalf("%s=0 did not disable DTLSMimicry", MimicryEnv)
	}
}

// A full session (DTLS handshake, SCTP, AUTH, tun/dns channels, ctrl Ping and
// a data-plane Probe) over a mimicked ClientHello. The server side is plain
// pion; only the client's hello changes.
func TestMimicrySessionWorks(t *testing.T) {
	l, dp := testListenerWithDataPlane(t, nil)
	sess, err := dialClient(t, l, "alice", testToken, func(c *DialConfig) { c.DTLSMimicry = true })
	if err != nil {
		t.Fatalf("Dial with DTLSMimicry: %v", err)
	}
	defer sess.Close()
	if sess.Info().Slot != 0 {
		t.Fatalf("slot = %d, want 0", sess.Info().Slot)
	}
	ip := mustIPv4(t, sess.Auth.VPNIP)
	stop := startICMPResponder(t, dp, ip)
	defer stop()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := sess.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	res, err := sess.Probe(ctx)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if res.RTTMs <= 0 || res.Bytes < 28 {
		t.Fatalf("probe result: %+v", res)
	}
	t.Logf("mimicked session: ping ok, probe rtt %.1f ms, %d bytes", res.RTTMs, res.Bytes)
}

// Every DTLS 1.2 fingerprint in covert-dtls must complete a real handshake
// against the pion listener and come up authenticated. LoadRandomFingerprint
// picks from this same list, so a fingerprint that fails here would be a
// random connection failure in production.
func TestMimicryAllFingerprints(t *testing.T) {
	fps := fingerprints.GetClientHelloFingerprints()
	if len(fps) == 0 {
		t.Fatal("covert-dtls returned no fingerprints")
	}
	// One client identity per fingerprint: the listener keeps a single
	// session per client, so reusing one name across concurrent dials would
	// evict live sessions instead of testing the hello.
	clients := make(map[string]string, len(fps))
	for i := range fps {
		clients[fmt.Sprintf("fp%d", i)] = testToken
	}
	l := startListener(t, newRegistry(t, clients), nil)
	type failure struct {
		idx int
		err error
	}
	var (
		mu       sync.Mutex
		failures []failure
		wg       sync.WaitGroup
	)
	const workers = 4
	jobs := make(chan int)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				m := &mimicry.MimickedClientHello{}
				if err := m.LoadFingerprint(fps[i]); err != nil {
					mu.Lock()
					failures = append(failures, failure{i, fmt.Errorf("LoadFingerprint: %w", err)})
					mu.Unlock()
					continue
				}
				sess, err := dialClient(t, l, fmt.Sprintf("fp%d", i), testToken, func(c *DialConfig) {
					c.ClientHelloHook = m.Hook
				})
				if err != nil {
					mu.Lock()
					failures = append(failures, failure{i, err})
					mu.Unlock()
					continue
				}
				_ = sess.Close()
			}
		}()
	}
	for i := range fps {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	for _, f := range failures {
		t.Errorf("fingerprint #%d (%.40s...): %v", f.idx, string(fps[f.idx]), f.err)
	}
	t.Logf("%d/%d DTLS 1.2 fingerprints completed a session", len(fps)-len(failures), len(fps))
}

// mimicProxy is a UDP relay that records every client->server datagram
// and forwards both directions, so the test can read the DTLS ClientHello that
// actually left the client.
type mimicProxy struct {
	client, server *net.UDPConn
	target         *net.UDPAddr

	mu        sync.Mutex
	clientAdr *net.UDPAddr
	up        [][]byte
}

func startMimicProxy(t *testing.T, target *net.UDPAddr) (*mimicProxy, int) {
	t.Helper()
	lo := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	client, err := net.ListenUDP("udp4", lo)
	if err != nil {
		t.Fatalf("proxy client socket: %v", err)
	}
	server, err := net.ListenUDP("udp4", lo)
	if err != nil {
		client.Close()
		t.Fatalf("proxy server socket: %v", err)
	}
	p := &mimicProxy{client: client, server: server, target: target}
	t.Cleanup(func() { client.Close(); server.Close() })
	go func() { // client -> server
		buf := make([]byte, 2048)
		for {
			n, from, err := client.ReadFromUDP(buf)
			if err != nil {
				return
			}
			p.mu.Lock()
			p.clientAdr = from
			p.up = append(p.up, append([]byte(nil), buf[:n]...))
			p.mu.Unlock()
			if _, err := server.WriteToUDP(buf[:n], target); err != nil {
				return
			}
		}
	}()
	go func() { // server -> client
		buf := make([]byte, 2048)
		for {
			n, _, err := server.ReadFromUDP(buf)
			if err != nil {
				return
			}
			p.mu.Lock()
			to := p.clientAdr
			p.mu.Unlock()
			if to != nil {
				client.WriteToUDP(buf[:n], to)
			}
		}
	}()
	return p, client.LocalAddr().(*net.UDPAddr).Port
}

// dtlsClientHelloBody returns the body of the first ClientHello the client
// sent (record header 13 bytes + handshake header 12 bytes stripped). STUN
// and other DTLS records are skipped.
func (p *mimicProxy) dtlsClientHelloBody() ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, d := range p.up {
		if len(d) < 13+12+34 || d[0] != 22 /* handshake */ || d[1] != 0xfe || d[2] != 0xfd {
			continue
		}
		if d[13] != 1 /* ClientHello */ {
			continue
		}
		bodyLen := int(d[14])<<16 | int(d[15])<<8 | int(d[16])
		if 13+12+bodyLen > len(d) {
			continue // fragmented across records: not expected for one hello
		}
		return append([]byte(nil), d[25:25+bodyLen]...), nil
	}
	return nil, fmt.Errorf("no ClientHello among %d datagrams", len(p.up))
}

// stableClientHello returns the part of a ClientHello body that mimicry
// reproduces verbatim: everything after version, random, session id and
// cookie (cipher suites, compression, extensions). Random/session id are
// per-connection by design.
func stableClientHello(t *testing.T, body []byte) []byte {
	t.Helper()
	if len(body) < 35 {
		t.Fatalf("ClientHello body too short (%d bytes)", len(body))
	}
	off := 2 + 32 // legacy_version + random
	sidLen := int(body[off])
	off += 1 + sidLen
	if off >= len(body) {
		t.Fatalf("bad session id length %d", sidLen)
	}
	cookieLen := int(body[off])
	off += 1 + cookieLen
	if off > len(body) {
		t.Fatalf("bad cookie length %d", cookieLen)
	}
	return body[off:]
}

// dialViaMimicProxy dials the listener via the recording proxy.
func dialViaMimicProxy(t *testing.T, l *Listener, proxyPort int, tweak func(*DialConfig)) (*Session, error) {
	t.Helper()
	ep := l.Endpoint()
	return dialClient(t, l, "alice", testToken, func(c *DialConfig) {
		c.Endpoint = Endpoint{Addr: ep.Addr, Port: proxyPort, Fingerprint: ep.Fingerprint}
		if tweak != nil {
			tweak(c)
		}
	})
}

// On the wire: the default pion ClientHello matches no browser fingerprint,
// while the mimicked one carries exactly one captured fingerprint's cipher
// suites, compression methods and extensions, byte for byte.
func TestMimicryChangesClientHelloOnWire(t *testing.T) {
	l, _ := testListenerWithDataPlane(t, nil)
	target := &net.UDPAddr{IP: net.ParseIP(l.Endpoint().Addr), Port: l.Endpoint().Port}

	fps := fingerprints.GetClientHelloFingerprints()
	type parsed struct {
		idx    int
		stable []byte
	}
	want := make([]parsed, 0, len(fps))
	for i, fp := range fps {
		raw, err := hex.DecodeString(string(fp))
		if err != nil {
			t.Fatalf("fingerprint #%d: %v", i, err)
		}
		want = append(want, parsed{i, stableClientHello(t, raw)})
	}
	matches := func(stable []byte) []int {
		var out []int
		for _, w := range want {
			if string(w.stable) == string(stable) {
				out = append(out, w.idx)
			}
		}
		return out
	}

	// 1) default pion hello
	defProxy, defPort := startMimicProxy(t, target)
	sess, err := dialViaMimicProxy(t, l, defPort, nil)
	if err != nil {
		t.Fatalf("default Dial through proxy: %v", err)
	}
	sess.Close()
	defBody, err := defProxy.dtlsClientHelloBody()
	if err != nil {
		t.Fatalf("default capture: %v", err)
	}
	defStable := stableClientHello(t, defBody)
	if m := matches(defStable); len(m) != 0 {
		t.Fatalf("default pion ClientHello matches fingerprints %v; the test's baseline is wrong", m)
	}

	// 2) mimicked hello
	mimProxy, mimPort := startMimicProxy(t, target)
	sess, err = dialViaMimicProxy(t, l, mimPort, func(c *DialConfig) { c.DTLSMimicry = true })
	if err != nil {
		t.Fatalf("mimicked Dial through proxy: %v", err)
	}
	sess.Close()
	mimBody, err := mimProxy.dtlsClientHelloBody()
	if err != nil {
		t.Fatalf("mimicked capture: %v", err)
	}
	mimStable := stableClientHello(t, mimBody)
	m := matches(mimStable)
	// Several constants in covert-dtls are the same hello under different
	// browser/OS names, so the same bytes can match more than one entry.
	if len(m) == 0 {
		t.Fatal("mimicked ClientHello matches no captured fingerprint")
	}
	if len(mimBody) == len(defBody) && string(mimBody) == string(defBody) {
		t.Fatal("mimicked ClientHello is byte-identical to the default one")
	}
	t.Logf("ClientHello body: default %d bytes (matches 0 fingerprints), mimicked %d bytes (matches %d fingerprint constants, first #%d: %.60s...)",
		len(defBody), len(mimBody), len(m), m[0], string(fps[m[0]]))
	if len(mimBody) <= len(defBody) {
		t.Logf("note: mimicked hello is not longer than the default (%d vs %d)", len(mimBody), len(defBody))
	}
}

// Transport end to end: Dial.DTLSMimicry is honoured through Connect.
func TestTransportConnectPassesMimicry(t *testing.T) {
	l, _ := testListenerWithDataPlane(t, nil)
	tr := &Transport{Dial: DialConfig{IncludeLoopback: true, DTLSMimicry: true}}
	sess, err := tr.Connect(context.Background(), transportiface.SessionConfig{
		Endpoints:   []transportiface.Endpoint{endpointOf(l)},
		ClientID:    "alice",
		AuthToken:   testToken,
		MTU:         1100,
		AuthTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Connect with DTLSMimicry: %v", err)
	}
	defer sess.Close()
	if !strings.HasPrefix(sess.Info().Endpoint, "127.0.0.1:") {
		t.Fatalf("endpoint = %q", sess.Info().Endpoint)
	}
}

var _ = handshake.MessageClientHello{}
