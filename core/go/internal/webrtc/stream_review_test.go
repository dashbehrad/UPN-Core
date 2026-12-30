package webrtc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/rand"
	"net"
	"testing"
	"time"

	pion "github.com/pion/webrtc/v4"
	"github.com/upn-network/upn/core/go/internal/netpolicy"
)

// streamReviewSession starts a listener with a permissive stream dialer and
// returns the client session and the server session.
func streamReviewSession(t *testing.T) (*Session, *ServerSession) {
	t.Helper()
	policy, err := netpolicy.New(true, nil)
	if err != nil {
		t.Fatalf("netpolicy.New: %v", err)
	}
	reg := newRegistry(t, map[string]string{"alice": testToken})
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.Streams = NewStreamDialer(policy, 1100-40)
		c.ResumeGrace = -1
	})
	sess, err := dialClient(t, l, "alice", testToken, nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { sess.Close() })
	srv := waitSession(t, l, 5*time.Second)
	return sess, srv
}

// TestStreamBackpressureBoundedBuffering: a target that writes far more than
// the stream window into a client that is not reading must block until the
// client reads. Before review H6 the receiver buffered without bound and the
// target's write finished immediately.
func TestStreamBackpressureBoundedBuffering(t *testing.T) {
	const size = 16 << 20
	payload := make([]byte, size)
	rand.New(rand.NewSource(7)).Read(payload)
	want := sha256.Sum256(payload)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	wrote := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			wrote <- err
			return
		}
		defer conn.Close()
		_, err = conn.Write(payload)
		wrote <- err
	}()

	sess, _ := streamReviewSession(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	st, err := sess.OpenStream(ctx, ln.Addr().String())
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	// Do not read for a while: the target's write must not be able to finish
	// into an unbounded buffer.
	select {
	case err := <-wrote:
		t.Fatalf("target wrote %d bytes while the client was not reading (err=%v): stream buffering is not bounded", size, err)
	case <-time.After(500 * time.Millisecond):
	}
	got := make([]byte, 0, size)
	buf := make([]byte, 64<<10)
	for {
		n, rerr := st.Read(buf)
		got = append(got, buf[:n]...)
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			t.Fatalf("stream read: %v (after %d bytes)", rerr, len(got))
		}
	}
	_ = st.Close()
	if len(got) != size {
		t.Fatalf("read %d bytes, want %d", len(got), size)
	}
	if sha256.Sum256(got) != want {
		t.Fatal("payload corrupted")
	}
	select {
	case err := <-wrote:
		if err != nil {
			t.Fatalf("target write: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("target write did not finish after the client read everything")
	}
}

// TestStreamOrderPreservedAfterOpen: bytes a target sends right after accept
// (a banner, a TLS ServerHello) must arrive in order. Before review H5 the
// open reply was read from a side queue while newer frames were delivered
// directly, so early bytes could overtake each other.
func TestStreamOrderPreservedAfterOpen(t *testing.T) {
	banner := make([]byte, 300<<10)
	rand.New(rand.NewSource(11)).Read(banner)
	want := sha256.Sum256(banner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for i := 0; i < 5; i++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = c.Write(banner)
			}(conn)
		}
	}()

	sess, _ := streamReviewSession(t)
	for i := 0; i < 5; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		st, err := sess.OpenStream(ctx, ln.Addr().String())
		cancel()
		if err != nil {
			t.Fatalf("OpenStream %d: %v", i, err)
		}
		got, err := io.ReadAll(st)
		_ = st.Close()
		if err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if len(got) != len(banner) {
			t.Fatalf("iteration %d: read %d bytes, want %d", i, len(got), len(banner))
		}
		if sha256.Sum256(got) != want {
			t.Fatalf("iteration %d: bytes out of order or corrupted", i)
		}
	}
}

// TestStreamOverrunResets: a peer that sends past the receive window is reset
// and nothing beyond the window is buffered (review H6).
func TestStreamOverrunResets(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(io.Discard, conn)
	}()

	sess, _ := streamReviewSession(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := sess.OpenStream(ctx, ln.Addr().String())
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	over := make([]byte, 1+streamWindow+1)
	over[0] = frameData
	st.ds.onMessage(pion.DataChannelMessage{Data: over})
	st.ds.mu.Lock()
	buffered := len(st.ds.buf)
	reset := st.ds.remoteReset
	st.ds.mu.Unlock()
	if buffered != 0 {
		t.Fatalf("buffered %d bytes after an overrun, want 0", buffered)
	}
	if !reset {
		t.Fatal("stream was not marked reset after an overrun")
	}
	if _, err := st.Read(make([]byte, 16)); !errors.Is(err, errStreamReset) {
		t.Fatalf("Read after overrun = %v, want errStreamReset", err)
	}
}

// TestDCStreamCreditAccounting: reading frees credit for the peer and an
// incoming credit frame raises the send window.
func TestDCStreamCreditAccounting(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(io.Discard, conn)
	}()

	sess, _ := streamReviewSession(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := sess.OpenStream(ctx, ln.Addr().String())
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	payload := bytes.Repeat([]byte("a"), 1000)
	frame := make([]byte, 1+len(payload))
	frame[0] = frameData
	copy(frame[1:], payload)
	st.ds.onMessage(pion.DataChannelMessage{Data: frame})
	buf := make([]byte, 1000)
	n, err := st.Read(buf)
	if err != nil || n != len(payload) || !bytes.Equal(buf[:n], payload) {
		t.Fatalf("Read = %d, %v; want %d bytes equal to the payload", n, err, len(payload))
	}
	// The buffer is empty after the read, so the whole amount is granted back.
	st.ds.mu.Lock()
	pending := st.ds.creditPending
	st.ds.mu.Unlock()
	if pending != 0 {
		t.Fatalf("creditPending = %d after the buffer drained, want 0", pending)
	}

	var credit [5]byte
	credit[0] = frameCredit
	binary.BigEndian.PutUint32(credit[1:], 4096)
	before := func() int64 {
		st.ds.mu.Lock()
		defer st.ds.mu.Unlock()
		return st.ds.sendCredit
	}()
	st.ds.onMessage(pion.DataChannelMessage{Data: credit[:]})
	if after := before + 4096; func() int64 {
		st.ds.mu.Lock()
		defer st.ds.mu.Unlock()
		return st.ds.sendCredit
	}() != after {
		t.Fatalf("sendCredit did not grow by the granted 4096 bytes")
	}
}

// TestServeStreamReleasesSlotOnFailure: a stream that fails to dial must
// release its concurrency slot and close the channel so the client's OpenStream
// returns instead of waiting for the open timeout (review H8).
func TestServeStreamReleasesSlotOnFailure(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	l := startListener(t, reg, func(c *ListenerConfig) {
		c.Streams = &fakeOpener{}
		c.ResumeGrace = -1
	})
	sess, err := dialClient(t, l, "alice", testToken, nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer sess.Close()
	srv := waitSession(t, l, 5*time.Second)

	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, err := sess.OpenStream(ctx, "example.com:80")
		cancel()
		if err == nil {
			t.Fatal("OpenStream succeeded with a failing dialer")
		}
		var se *StreamError
		if !errors.As(err, &se) || se.Code != "dial_failed" {
			t.Fatalf("OpenStream error = %v, want StreamError dial_failed", err)
		}
		waitFor(t, 3*time.Second, "stream slot released", func() bool { return len(srv.streamSem) == 0 })
	}
}
