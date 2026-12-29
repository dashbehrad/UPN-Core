package webrtc

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// TestSoak is the M1 soak: it is skipped unless UPN_WEBRTC_SOAK=1 is set.
// UPN_WEBRTC_SOAK_SECONDS overrides the default 300 s duration.
//
// Each round dials a fresh session, pushes 32 MiB up through the ctrl echo
// (verified byte for byte with the server's running SHA-256), pulls 32 MiB
// down through the tun channel, closes the session and checks that the
// goroutine count returns to the pre-dial level.
func TestSoak(t *testing.T) {
	if os.Getenv("UPN_WEBRTC_SOAK") != "1" {
		t.Skip("soak test: set UPN_WEBRTC_SOAK=1 (optional UPN_WEBRTC_SOAK_SECONDS, default 300)")
	}
	dur := 5 * time.Minute
	if v := os.Getenv("UPN_WEBRTC_SOAK_SECONDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			t.Fatalf("bad UPN_WEBRTC_SOAK_SECONDS %q", v)
		}
		dur = time.Duration(n) * time.Second
	}

	const (
		chunk      = 16 << 10 // SCTP message size on the echo path, prefix included
		payloadLen = chunk - 1
		chunks     = 2048 // 2048 * 16383 = 33,552,384 bytes, just under 32 MiB
		upBytes    = chunks * payloadLen
		tunPktSize = 1024
		tunPackets = 32768 // 32 MiB down over tun
		downBytes  = tunPktSize * tunPackets
	)

	// Deterministic payload and the SHA-256 the server must report for one
	// full up transfer.
	base := make([]byte, payloadLen)
	for i := range base {
		base[i] = byte(i*131 + 7 + i>>8)
	}
	wantHash := sha256.New()
	for i := 0; i < chunks; i++ {
		wantHash.Write(base)
	}
	var wantSum [32]byte
	copy(wantSum[:], wantHash.Sum(nil))

	reg := newRegistry(t, map[string]string{"alice": testToken})
	tunCh := make(chan *ServerSession, 1)
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.OnTun = func(s *ServerSession) {
			select {
			case tunCh <- s:
			default:
			}
		}
	})

	baseGoroutines := runtime.NumGoroutine()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	baseHeap := ms.HeapAlloc
	t.Logf("start: goroutines=%d heap=%d MiB duration=%s", baseGoroutines, baseHeap>>20, dur)

	deadline := time.Now().Add(dur)
	rounds := 0
	worstClosedGoroutines := 0
	var totalUp, totalDown uint64

	for time.Now().Before(deadline) {
		rounds++
		roundStart := time.Now()

		sess, err := dialClient(t, l, "alice", testToken, nil)
		if err != nil {
			t.Fatalf("round %d: Dial: %v", rounds, err)
		}
		var srv *ServerSession
		select {
		case srv = <-tunCh:
		case <-time.After(5 * time.Second):
			t.Fatalf("round %d: server did not report the tun channel", rounds)
		}

		// Up: ctrl echo, integrity checked.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		upStart := time.Now()
		for i := 0; i < chunks; i++ {
			for {
				if sess.Ctrl().BufferedAmount() > 4<<20 {
					time.Sleep(200 * time.Microsecond)
					continue
				}
				if err := sess.SendEcho(base); err != nil {
					cancel()
					t.Fatalf("round %d: SendEcho %d: %v", rounds, i, err)
				}
				break
			}
		}
		total, sum, err := sess.WaitEcho(ctx, upBytes)
		cancel()
		if err != nil {
			t.Fatalf("round %d: WaitEcho: %v (total=%d)", rounds, err, total)
		}
		if total != upBytes {
			t.Fatalf("round %d: echo total %d, want %d", rounds, total, upBytes)
		}
		if sum != wantSum {
			t.Fatalf("round %d: echo sha256 %x, want %x", rounds, sum, wantSum)
		}
		upDur := time.Since(upStart)

		// Down: tun, unreliable/unordered, so the client only counts bytes.
		var rx atomic.Uint64
		sess.OnTun(func(p []byte) { rx.Add(uint64(len(p))) })
		downStart := time.Now()
		pkt := make([]byte, tunPktSize)
		for i := 0; i < tunPackets; i++ {
			binary.BigEndian.PutUint32(pkt[:4], uint32(i))
			for {
				err := srv.SendTun(pkt)
				if err == nil {
					break
				}
				if errors.Is(err, ErrBackpressure) {
					time.Sleep(100 * time.Microsecond)
					continue
				}
				t.Fatalf("round %d: SendTun %d: %v", rounds, i, err)
			}
		}
		// Wait until the byte count has been quiet for 500 ms (or 30 s).
		last := uint64(0)
		quietSince := time.Now()
		for time.Since(quietSince) < 500*time.Millisecond {
			cur := rx.Load()
			if cur != last {
				last = cur
				quietSince = time.Now()
			}
			if time.Since(downStart) > 30*time.Second {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		downDur := time.Since(downStart)
		got := rx.Load()
		if got > downBytes {
			t.Fatalf("round %d: received %d bytes on tun, more than the %d sent", rounds, got, downBytes)
		}
		totalUp += upBytes
		totalDown += got
		t.Logf("round %d: up 32MiB sha256 ok in %s (%.1f MiB/s); down %d/%d bytes (%.3f%%) in %s (%.1f MiB/s); round %s",
			rounds, upDur, float64(upBytes)/(1<<20)/upDur.Seconds(),
			got, downBytes, 100*float64(got)/downBytes, downDur, float64(got)/(1<<20)/downDur.Seconds(),
			time.Since(roundStart))

		if err := sess.Close(); err != nil {
			t.Fatalf("round %d: close: %v", rounds, err)
		}
		// The listener must forget the session and the goroutines must return.
		settle := time.Now().Add(5 * time.Second)
		for time.Now().Before(settle) {
			if len(l.Sessions()) == 0 && runtime.NumGoroutine() <= baseGoroutines+4 {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		g := runtime.NumGoroutine()
		if g > worstClosedGoroutines {
			worstClosedGoroutines = g
		}
		if len(l.Sessions()) != 0 {
			t.Fatalf("round %d: listener still holds %d session(s) after close", rounds, len(l.Sessions()))
		}
		if g > baseGoroutines+8 {
			t.Fatalf("round %d: goroutines %d after close, baseline %d (leak)", rounds, g, baseGoroutines)
		}
	}

	// Final check after the listener is closed.
	if err := l.Close(); err != nil {
		t.Fatalf("listener close: %v", err)
	}
	settle := time.Now().Add(5 * time.Second)
	for time.Now().Before(settle) {
		if runtime.NumGoroutine() <= baseGoroutines+2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	runtime.GC()
	runtime.ReadMemStats(&ms)
	endGoroutines := runtime.NumGoroutine()
	t.Logf("end: rounds=%d up=%d MiB down=%d MiB goroutines=%d (baseline %d, worst after close %d) heap=%d MiB (baseline %d MiB)",
		rounds, totalUp>>20, totalDown>>20, endGoroutines, baseGoroutines, worstClosedGoroutines, ms.HeapAlloc>>20, baseHeap>>20)
	if rounds == 0 {
		t.Fatal("soak ran no rounds")
	}
	if endGoroutines > baseGoroutines+4 {
		t.Errorf("goroutines after soak: %d, baseline %d", endGoroutines, baseGoroutines)
	}
}
