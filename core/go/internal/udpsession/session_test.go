package udpsession

import (
	"bytes"
	"crypto/rand"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// lossyBridge simulates a UDP path with packet loss and reordering.
type lossyBridge struct {
	mu      sync.Mutex
	counter uint64
	dest    chan []byte
}

func (b *lossyBridge) send(pkt []byte) error {
	cp := append([]byte(nil), pkt...)
	b.mu.Lock()
	b.counter++
	n := b.counter
	b.mu.Unlock()
	if n%7 == 0 {
		return nil // drop one in seven packets
	}
	select {
	case b.dest <- cp:
	default:
	}
	return nil
}

func routeSession(s *Session, ch chan []byte, stop <-chan struct{}) {
	for {
		select {
		case pkt := <-ch:
			// Reorder: hold one packet and release it after the next one.
			select {
			case next := <-ch:
				s.Deliver(next)
				s.Deliver(pkt)
			case <-time.After(2 * time.Millisecond):
				s.Deliver(pkt)
			case <-stop:
				return
			}
		case <-stop:
			return
		}
	}
}

func TestSessionStreamWithLossAndReordering(t *testing.T) {
	toA := make(chan []byte, 1024)
	toB := make(chan []byte, 1024)
	bridgeToA := &lossyBridge{dest: toA}
	bridgeToB := &lossyBridge{dest: toB}

	sessA := New(101, bridgeToB.send, 0, nil)
	sessB := New(101, bridgeToA.send, 0, nil)
	defer sessA.Close()
	defer sessB.Close()

	stop := make(chan struct{})
	defer close(stop)
	go routeSession(sessA, toA, stop)
	go routeSession(sessB, toB, stop)

	payload := make([]byte, 96*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = sessA.Write(payload)
		_ = sessA.CloseWrite()
	}()

	done := make(chan []byte, 1)
	go func() {
		got, err := io.ReadAll(sessB)
		if err != nil {
			t.Errorf("read: %v", err)
			done <- nil
			return
		}
		done <- got
	}()

	select {
	case got := <-done:
		if !bytes.Equal(got, payload) {
			t.Fatalf("payload mismatch: got %d bytes, want %d", len(got), len(payload))
		}
	case <-time.After(20 * time.Second):
		t.Fatal("timed out waiting for reliable stream")
	}

	// Reverse direction must work after the half-close as well.
	response := []byte("server response after half-close")
	go func() {
		_, _ = sessB.Write(response)
		_ = sessB.CloseWrite()
	}()
	got := make([]byte, len(response))
	_ = sessA.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, err := io.ReadFull(sessA, got)
	if err != nil {
		t.Fatalf("reverse read: %v", err)
	}
	if n != len(response) || string(got) != string(response) {
		t.Fatalf("reverse payload mismatch: %q", got[:n])
	}
}

func TestSessionWriteAfterCloseFails(t *testing.T) {
	var sent atomic.Int32
	s := New(7, func([]byte) error { sent.Add(1); return nil }, 0, nil)
	_ = s.Close()
	if _, err := s.Write([]byte("hello")); err == nil {
		t.Fatal("write after close must fail")
	}
}
