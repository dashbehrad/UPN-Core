package webrtc

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/upn-network/upn/core/go/internal/netem"
)

// This file holds the M6 impairment benchmark. It is not a pass/fail test:
// it measures connect time, tun throughput (down and up) and s-N stream
// throughput (down and up) over a UDP flow that is delayed and loses
// datagrams at a configured rate, and logs one BENCH line per run.
//
// Run with:
//
//	UPN_WEBRTC_BENCH=1 go test -count=1 -run TestImpairmentBench -v -timeout 30m ./internal/webrtc
//
// Optional environment:
//
//	UPN_WEBRTC_BENCH_TUN_KIB     payload per tun direction in KiB (default 256)
//	UPN_WEBRTC_BENCH_STREAM_KIB  payload per stream direction in KiB (default 1024)
//	UPN_WEBRTC_BENCH_DEADLINE    per-transfer deadline, Go duration (default 45s)
//	UPN_WEBRTC_BENCH_RUNS        runs per condition (default 1)
//	UPN_WEBRTC_BENCH_ONLY        comma list of "loss:rtt" in % and ms, e.g. "0:0,3:150"
//
// The impairment comes from internal/netem, a userspace UDP proxy that adds
// one-way delay and drops datagrams with a fixed probability in each
// direction. docs/PERFORMANCE_BASELINE.md §7 explains why this sandbox
// cannot use tc netem and gives the equivalent tc commands.

func envInt(name string, def int) int {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

func envDuration(name string, def time.Duration) time.Duration {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return def
	}
	return d
}

// benchOpener dials the s-N stream target directly: the benchmark measures the
// tunnel, not the server's egress policy.
type benchOpener struct{}

func (benchOpener) OpenStream(ctx context.Context, target string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp4", target)
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// startBenchTarget starts the raw TCP target for stream runs. The client
// sends a 5-byte request: one type byte and a big-endian uint32 length.
//
//	'D': the target writes <length> bytes and half-closes.
//	'U': the target reads <length> bytes, replies with one byte, and closes.
func startBenchTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("bench target listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go benchServeTarget(c)
		}
	}()
	return ln.Addr().String()
}

func benchServeTarget(c net.Conn) {
	defer c.Close()
	var hdr [5]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	n := int64(binary.BigEndian.Uint32(hdr[1:]))
	switch hdr[0] {
	case 'D':
		_, _ = io.CopyN(c, zeroReader{}, n)
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	case 'U':
		if _, err := io.CopyN(io.Discard, c, n); err != nil {
			return
		}
		_, _ = c.Write([]byte{1})
	}
}

type benchCondition struct {
	loss float64
	rtt  time.Duration
}

func (c benchCondition) String() string {
	return fmt.Sprintf("%d:%d", int(c.loss*100+0.5), int(c.rtt/time.Millisecond))
}

var benchMatrix = []benchCondition{
	{0, 0}, {0, 50 * time.Millisecond}, {0, 150 * time.Millisecond},
	{0.01, 0}, {0.01, 50 * time.Millisecond}, {0.01, 150 * time.Millisecond},
	{0.03, 0}, {0.03, 50 * time.Millisecond}, {0.03, 150 * time.Millisecond},
}

func benchWanted(only string, c benchCondition) bool {
	if strings.TrimSpace(only) == "" {
		return true
	}
	for _, want := range strings.Split(only, ",") {
		if strings.TrimSpace(want) == c.String() {
			return true
		}
	}
	return false
}

func mbit(bytes int64, d time.Duration) float64 {
	if d <= 0 || bytes <= 0 {
		return 0
	}
	return float64(bytes) * 8 / d.Seconds() / 1e6
}

// waitStable waits until counter has not changed for quiet, or max elapses,
// and returns its final value.
func waitStable(counter *atomic.Int64, quiet, max time.Duration) int64 {
	start := time.Now()
	last := counter.Load()
	lastChange := start
	for time.Since(start) < max {
		time.Sleep(20 * time.Millisecond)
		cur := counter.Load()
		if cur != last {
			last = cur
			lastChange = time.Now()
			continue
		}
		if time.Since(lastChange) >= quiet {
			break
		}
	}
	return counter.Load()
}

func benchStreamDown(ctx context.Context, sess *Session, target string, n int64) (int64, time.Duration, error) {
	st, err := sess.OpenStream(ctx, target)
	if err != nil {
		return 0, 0, err
	}
	defer st.Close()
	var hdr [5]byte
	hdr[0] = 'D'
	binary.BigEndian.PutUint32(hdr[1:], uint32(n))
	start := time.Now()
	if _, err := st.Write(hdr[:]); err != nil {
		return 0, time.Since(start), err
	}
	type result struct {
		n   int64
		err error
	}
	ch := make(chan result, 1)
	go func() {
		got, err := io.CopyN(io.Discard, st, n)
		ch <- result{got, err}
	}()
	select {
	case r := <-ch:
		return r.n, time.Since(start), r.err
	case <-ctx.Done():
		_ = st.Close()
		select {
		case r := <-ch:
			return r.n, time.Since(start), fmt.Errorf("deadline %v after %d bytes", ctx.Err(), r.n)
		case <-time.After(2 * time.Second):
			return 0, time.Since(start), fmt.Errorf("deadline %v; reader did not unblock", ctx.Err())
		}
	}
}

func benchStreamUp(ctx context.Context, sess *Session, target string, n int64) (int64, time.Duration, error) {
	st, err := sess.OpenStream(ctx, target)
	if err != nil {
		return 0, 0, err
	}
	defer st.Close()
	var hdr [5]byte
	hdr[0] = 'U'
	binary.BigEndian.PutUint32(hdr[1:], uint32(n))
	start := time.Now()
	if _, err := st.Write(hdr[:]); err != nil {
		return 0, time.Since(start), err
	}
	var sent atomic.Int64
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 32<<10)
		for sent.Load() < n {
			chunk := buf
			if rem := n - sent.Load(); rem < int64(len(chunk)) {
				chunk = chunk[:rem]
			}
			w, err := st.Write(chunk)
			sent.Add(int64(w))
			if err != nil {
				done <- err
				return
			}
		}
		var ack [1]byte
		_, err := io.ReadFull(st, ack[:])
		done <- err
	}()
	select {
	case err := <-done:
		return sent.Load(), time.Since(start), err
	case <-ctx.Done():
		_ = st.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		return sent.Load(), time.Since(start), fmt.Errorf("deadline %v", ctx.Err())
	}
}

// tunSend sends n bytes of size-byte packets with the given send function,
// waiting out ErrBackpressure instead of dropping.
func tunSend(n, size int, send func([]byte) error, deadline time.Time) (int, time.Duration, error) {
	pkt := make([]byte, size)
	start := time.Now()
	sent := 0
	for sent < n {
		if time.Now().After(deadline) {
			return sent, time.Since(start), errors.New("deadline while sending tun packets")
		}
		err := send(pkt)
		if err != nil {
			if errors.Is(err, ErrBackpressure) {
				time.Sleep(500 * time.Microsecond)
				continue
			}
			return sent, time.Since(start), err
		}
		sent += size
	}
	return sent, time.Since(start), nil
}

// runBench runs the whole sequence once under one impairment condition and
// returns a single-line summary.
func runBench(t *testing.T, cond benchCondition, target string, tunBytes, streamBytes int, deadline time.Duration, seed int64) string {
	t.Helper()
	reg := newRegistry(t, map[string]string{"bench": testToken})
	var (
		upMu     sync.Mutex
		upRecv   atomic.Int64
		upLast   atomic.Int64 // unix nanos of the last tun packet the server got
		downLast atomic.Int64 // unix nanos of the last tun packet the client got
		srvCh    = make(chan *ServerSession, 1)
	)
	l, err := Listen(ListenerConfig{
		Addr:            "127.0.0.1:0",
		Registry:        reg,
		MTU:             1100,
		IncludeLoopback: true,
		AuthTimeout:     10 * time.Second,
		Streams:         benchOpener{},
		ResumeGrace:     -1,
		OnTunMessage: func(_ *ServerSession, p []byte) {
			upMu.Lock()
			upRecv.Add(int64(len(p)))
			upLast.Store(time.Now().UnixNano())
			upMu.Unlock()
		},
		OnTun: func(s *ServerSession) {
			select {
			case srvCh <- s:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer l.Close()
	ep := l.Endpoint()
	// UPN_WEBRTC_BENCH_NETEM=1 skips the in-process proxy: the impairment then
	// comes from a real tc netem qdisc on the loopback (commands in
	// docs/PERFORMANCE_BASELINE.md §7) and the client dials the listener
	// directly.
	var proxy *netem.Proxy
	clientPort := ep.Port
	if os.Getenv("UPN_WEBRTC_BENCH_NETEM") != "1" {
		proxy, err = netem.Start(netem.Config{
			Listen: "127.0.0.1:0",
			Target: net.JoinHostPort(ep.Addr, strconv.Itoa(ep.Port)),
			Loss:   cond.loss,
			Delay:  cond.rtt / 2,
			Seed:   seed,
		})
		if err != nil {
			t.Fatalf("netem: %v", err)
		}
		defer proxy.Close()
		clientPort = proxy.Port()
	}

	dialStart := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	sess, err := Dial(ctx, DialConfig{
		Endpoint:        Endpoint{Addr: "127.0.0.1", Port: clientPort, Fingerprint: ep.Fingerprint},
		ClientID:        "bench",
		Key:             CredentialKey(testToken),
		IncludeLoopback: true,
		MTU:             1100,
		AuthTimeout:     30 * time.Second,
	})
	cancel()
	if err != nil {
		t.Fatalf("Dial (%s): %v", cond, err)
	}
	defer sess.Close()
	connect := time.Since(dialStart)

	var srv *ServerSession
	select {
	case srv = <-srvCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("server tun channel never opened (%s)", cond)
	}

	// Tun down: server sends, client counts.
	var downRecv atomic.Int64
	sess.OnTun(func(p []byte) {
		downRecv.Add(int64(len(p)))
		downLast.Store(time.Now().UnixNano())
	})
	dlStart := time.Now()
	downSent, downSendDur, downErr := tunSend(tunBytes, 1024, srv.SendTun, dlStart.Add(deadline))
	downGot := waitStable(&downRecv, time.Second, deadline)
	downDur := tunSpan(dlStart, downSendDur, &downLast, downGot)

	// Tun up: client sends, server counts.
	upStart := time.Now()
	upSent, upSendDur, upErr := tunSend(tunBytes, 1024, sess.SendTun, upStart.Add(deadline))
	upGot := waitStable(&upRecv, time.Second, deadline)
	upDur := tunSpan(upStart, upSendDur, &upLast, upGot)

	// Stream down.
	sctx, scancel := context.WithTimeout(context.Background(), deadline)
	sdGot, sdDur, sdErr := benchStreamDown(sctx, sess, target, int64(streamBytes))
	scancel()

	// Stream up.
	uctx, ucancel := context.WithTimeout(context.Background(), deadline)
	suGot, suDur, suErr := benchStreamUp(uctx, sess, target, int64(streamBytes))
	ucancel()

	var b strings.Builder
	fmt.Fprintf(&b, "BENCH loss=%.0f%% rtt=%dms", cond.loss*100, cond.rtt/time.Millisecond)
	fmt.Fprintf(&b, " connect=%s", connect.Round(time.Millisecond))
	fmt.Fprintf(&b, " tun_down=%d/%dB send=%s span=%s %.2fMbit/s%s", downGot, downSent, downSendDur.Round(time.Millisecond), downDur.Round(time.Millisecond), mbit(downGot, downDur), errSuffix(downErr))
	fmt.Fprintf(&b, " tun_up=%d/%dB send=%s span=%s %.2fMbit/s%s", upGot, upSent, upSendDur.Round(time.Millisecond), upDur.Round(time.Millisecond), mbit(upGot, upDur), errSuffix(upErr))
	fmt.Fprintf(&b, " stream_down=%d/%dB %s %.2fMbit/s%s", sdGot, streamBytes, sdDur.Round(time.Millisecond), mbit(sdGot, sdDur), errSuffix(sdErr))
	fmt.Fprintf(&b, " stream_up=%d/%dB %s %.2fMbit/s%s", suGot, streamBytes, suDur.Round(time.Millisecond), mbit(suGot, suDur), errSuffix(suErr))
	if proxy != nil {
		st := proxy.Stats()
		fmt.Fprintf(&b, " proxy_up=%d down=%d dropped_up=%d dropped_down=%d delivered_up=%d delivered_down=%d",
			st.Up, st.Down, st.DroppedUp, st.DroppedDown, st.DeliveredUp, st.DeliveredDown)
	} else {
		fmt.Fprintf(&b, " proxy=none(tc netem)")
	}
	return b.String()
}

// tunSpan is the time from the start of the send until the last packet that
// arrived was seen (or the send duration when nothing arrived). The quiet
// drain wait that waitStable adds is not part of it.
func tunSpan(start time.Time, sendDur time.Duration, last *atomic.Int64, got int64) time.Duration {
	if got == 0 || last.Load() == 0 {
		return sendDur
	}
	d := time.Unix(0, last.Load()).Sub(start)
	if d < sendDur {
		d = sendDur
	}
	return d
}

func errSuffix(err error) string {
	if err == nil {
		return ""
	}
	return " ERR(" + err.Error() + ")"
}

func TestImpairmentBench(t *testing.T) {
	if os.Getenv("UPN_WEBRTC_BENCH") != "1" {
		t.Skip("set UPN_WEBRTC_BENCH=1 to run the impairment matrix")
	}
	tunBytes := envInt("UPN_WEBRTC_BENCH_TUN_KIB", 256) << 10
	streamBytes := envInt("UPN_WEBRTC_BENCH_STREAM_KIB", 1024) << 10
	deadline := envDuration("UPN_WEBRTC_BENCH_DEADLINE", 45*time.Second)
	runs := envInt("UPN_WEBRTC_BENCH_RUNS", 1)
	only := os.Getenv("UPN_WEBRTC_BENCH_ONLY")
	target := startBenchTarget(t)
	for _, cond := range benchMatrix {
		if !benchWanted(only, cond) {
			continue
		}
		for run := 0; run < runs; run++ {
			line := runBench(t, cond, target, tunBytes, streamBytes, deadline, int64(run+1))
			t.Logf("run=%d %s", run+1, line)
		}
	}
}
