package desync

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// listenLoopback starts a TCP listener on 127.0.0.1.
func listenLoopback(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// acceptAll accepts one connection on ln, reads it until the client closes it
// and sends the bytes on the returned channel (nil when Accept fails).
func acceptAll(ln net.Listener) <-chan []byte {
	ch := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			ch <- nil
			return
		}
		defer conn.Close()
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		b, err := io.ReadAll(conn)
		if err != nil {
			ch <- nil
			return
		}
		ch <- b
	}()
	return ch
}

// readAll waits for the bytes acceptAll collected.
func readAll(t *testing.T, ch <-chan []byte) []byte {
	t.Helper()
	select {
	case b := <-ch:
		if b == nil {
			t.Fatal("listener did not receive the connection")
		}
		return b
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the listener")
		return nil
	}
}

// loopbackDialer returns a Dialer for mode that cuts at the SNI.
func loopbackDialer(mode Mode) *Dialer {
	return NewDialer(Config{Mode: mode, SplitMode: "sni", FakeSNI: DefaultFakeSNI, TTL: DefaultTTL})
}

func TestDialerLoopbackModes(t *testing.T) {
	hello := mustHelloRaw(t, "example.com")
	after := []byte("application data after the handshake")

	// Loopback delivers packets sent with TTL 1, and a fake prefix is skipped
	// for a loopback destination, so every mode must deliver the original
	// hello followed by the later write, intact and in order.
	for _, mode := range []Mode{ModeOff, ModeSplit, ModeDisorder, ModeAuto, ModeFake} {
		t.Run(string(mode), func(t *testing.T) {
			ln := listenLoopback(t)
			ch := acceptAll(ln)
			conn, err := loopbackDialer(mode).Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			if n, err := conn.Write(hello); err != nil || n != len(hello) {
				t.Fatalf("Write(hello) = %d, %v; want %d, nil", n, err, len(hello))
			}
			if n, err := conn.Write(after); err != nil || n != len(after) {
				t.Fatalf("Write(after) = %d, %v; want %d, nil", n, err, len(after))
			}
			if err := conn.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			want := append(append([]byte(nil), hello...), after...)
			if got := readAll(t, ch); !bytes.Equal(got, want) {
				t.Fatalf("listener got %d bytes, want the %d-byte hello plus the %d-byte trailing write", len(got), len(hello), len(after))
			}
		})
	}
}

func TestDialerPartialHelloWrites(t *testing.T) {
	hello := mustHelloRaw(t, "example.com")
	if len(hello) < 16 {
		t.Fatalf("test hello of %d bytes is too short", len(hello))
	}
	ln := listenLoopback(t)
	ch := acceptAll(ln)
	conn, err := loopbackDialer(ModeDisorder).Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	// The hello arrives in pieces: one byte, the rest of the record header,
	// then two halves of the body.
	half := len(hello) / 2
	chunks := [][]byte{hello[:1], hello[1:5], hello[5:half], hello[half:]}
	for i, c := range chunks {
		n, err := conn.Write(c)
		if err != nil || n != len(c) {
			t.Fatalf("Write(chunk %d of %d bytes) = %d, %v; want %d, nil", i, len(c), n, err, len(c))
		}
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := readAll(t, ch); !bytes.Equal(got, hello) {
		t.Fatalf("listener got %d bytes, want the %d-byte hello", len(got), len(hello))
	}
}

func TestDialerHelloWithTrailingDataInOneWrite(t *testing.T) {
	hello := mustHelloRaw(t, "example.com")
	extra := []byte("trailing data in the same write")
	payload := append(append([]byte(nil), hello...), extra...)

	ln := listenLoopback(t)
	ch := acceptAll(ln)
	conn, err := loopbackDialer(ModeSplit).Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	if n, err := conn.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("Write(payload) = %d, %v; want %d, nil", n, err, len(payload))
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := readAll(t, ch); !bytes.Equal(got, payload) {
		t.Fatalf("listener got %d bytes, want the %d-byte hello plus trailing data", len(got), len(payload))
	}
}

func TestDialerNonTLSPassthrough(t *testing.T) {
	req := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	t.Run("written in two parts", func(t *testing.T) {
		ln := listenLoopback(t)
		ch := acceptAll(ln)
		conn, err := NewDialer(DefaultConfig()).Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		if n, err := conn.Write(req[:4]); err != nil || n != 4 {
			t.Fatalf("Write(first part) = %d, %v; want 4, nil", n, err)
		}
		if n, err := conn.Write(req[4:]); err != nil || n != len(req)-4 {
			t.Fatalf("Write(second part) = %d, %v; want %d, nil", n, err, len(req)-4)
		}
		if err := conn.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if got := readAll(t, ch); !bytes.Equal(got, req) {
			t.Fatalf("listener got %q, want %q", got, req)
		}
	})

	t.Run("short text", func(t *testing.T) {
		ln := listenLoopback(t)
		ch := acceptAll(ln)
		conn, err := loopbackDialer(ModeDisorder).Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		msg := []byte("hello")
		if n, err := conn.Write(msg); err != nil || n != len(msg) {
			t.Fatalf("Write = %d, %v; want %d, nil", n, err, len(msg))
		}
		if err := conn.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if got := readAll(t, ch); !bytes.Equal(got, msg) {
			t.Fatalf("listener got %q, want %q", got, msg)
		}
	})
}

func TestDialerRejectsOtherNetworks(t *testing.T) {
	d := NewDialer(DefaultConfig())
	for _, network := range []string{"udp", "udp4", "udp6", "unix", "unixgram", "ip", ""} {
		if _, err := d.Dial(network, "127.0.0.1:1"); !errors.Is(err, ErrUnsupportedNetwork) {
			t.Errorf("Dial(%q) error = %v, want ErrUnsupportedNetwork", network, err)
		}
	}
}

func TestDialerInvalidConfig(t *testing.T) {
	d := NewDialer(Config{Mode: ModeFake, SplitMode: "sni", FakeSNI: "1.1.1.1", TTL: DefaultTTL})
	if _, err := d.Dial("tcp", "127.0.0.1:1"); !errors.Is(err, ErrInvalidFakeSNI) {
		t.Errorf("Dial with an IP-literal fake SNI = %v, want ErrInvalidFakeSNI", err)
	}
}

func TestDialerZeroValue(t *testing.T) {
	hello := mustHelloRaw(t, "example.com")
	ln := listenLoopback(t)
	ch := acceptAll(ln)

	var d Dialer // zero Config is DefaultConfig, zero Dialer uses the default dialer
	conn, err := d.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	if conn.LocalAddr() == nil || conn.RemoteAddr() == nil {
		t.Fatal("the wrapped connection lost its addresses")
	}
	if got := conn.RemoteAddr().String(); got != ln.Addr().String() {
		t.Errorf("RemoteAddr() = %q, want %q", got, ln.Addr().String())
	}
	if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Errorf("SetWriteDeadline: %v", err)
	}
	if n, err := conn.Write(hello); err != nil || n != len(hello) {
		t.Fatalf("Write(hello) = %d, %v; want %d, nil", n, err, len(hello))
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		t.Errorf("SetDeadline: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := readAll(t, ch); !bytes.Equal(got, hello) {
		t.Fatalf("listener got %d bytes, want the %d-byte hello", len(got), len(hello))
	}
}
