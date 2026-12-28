package transport

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

// testClientHello builds a minimal TLS ClientHello with an SNI host.
func testClientHello(host string) []byte {
	sni := []byte(host)
	entry := append([]byte{0x00, byte(len(sni) >> 8), byte(len(sni))}, sni...)
	list := append([]byte{byte(len(entry) >> 8), byte(len(entry))}, entry...)
	extSNI := append([]byte{0x00, 0x00, byte(len(list) >> 8), byte(len(list))}, list...)
	body := append([]byte{0x03, 0x03}, make([]byte, 32)...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00)
	body = append(body, byte(len(extSNI)>>8), byte(len(extSNI)))
	body = append(body, extSNI...)
	hs := append([]byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

func runInjection(t *testing.T, vector string, clientBytes []byte) []byte {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	received := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		data, _ := io.ReadAll(c)
		received <- data
	}()
	upstream, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	p := NewLocalProxy()
	p.SetDPIVector(vector)
	p.copyClientToUpstream(upstream, bufio.NewReader(bytes.NewReader(clientBytes)))
	if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	select {
	case got := <-received:
		return got
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for stream")
		return nil
	}
}

func extractHandshake(t *testing.T, stream []byte) []byte {
	t.Helper()
	var hs []byte
	pos := 0
	for pos < len(stream) {
		if pos+5 > len(stream) {
			t.Fatalf("truncated record at %d", pos)
		}
		if stream[pos] != 0x16 {
			t.Fatalf("unexpected record type %#x at %d", stream[pos], pos)
		}
		n := int(stream[pos+3])<<8 | int(stream[pos+4])
		if pos+5+n > len(stream) {
			t.Fatalf("record length %d exceeds stream", n)
		}
		if n > 0 {
			hs = append(hs, stream[pos+5:pos+5+n]...)
		}
		pos += 5 + n
	}
	return hs
}

func TestOOBInjectionKeepsNonTLSStreamIntact(t *testing.T) {
	stream := append([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"), make([]byte, 4096)...)
	got := runInjection(t, "auto", stream)
	if !bytes.Equal(got, stream) {
		t.Fatalf("non-TLS stream corrupted: got %d bytes, want %d", len(got), len(stream))
	}
}

func TestDefaultVectorMutatesTLSClientHelloValidly(t *testing.T) {
	hello := testClientHello("example.com")
	got := runInjection(t, "auto", hello)
	// Auto reframes the ClientHello into multiple TLS records, so the byte
	// stream is longer, but the handshake content must be identical and the
	// urgent byte must never appear inline.
	if len(got) <= len(hello) {
		t.Fatalf("expected reframed stream to be longer, got %d", len(got))
	}
	hs := extractHandshake(t, got)
	if !bytes.Equal(hs, hello[5:]) {
		t.Fatalf("handshake content changed: got %d bytes, want %d", len(hs), len(hello[5:]))
	}
}

func TestOffVectorPassesTLSUntouched(t *testing.T) {
	hello := testClientHello("example.com")
	stream := append(append([]byte(nil), hello...), []byte("TAIL")...)
	got := runInjection(t, "off", stream)
	if !bytes.Equal(got, stream) {
		t.Fatalf("off vector modified the stream")
	}
}
