package transport

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func buildClientHello(host string) []byte {
	sni := []byte(host)
	entry := append([]byte{0x00, byte(len(sni) >> 8), byte(len(sni))}, sni...)
	list := append([]byte{byte(len(entry) >> 8), byte(len(entry))}, entry...)
	extSNI := append([]byte{0x00, 0x00, byte(len(list) >> 8), byte(len(list))}, list...)
	body := append([]byte{0x03, 0x03}, make([]byte, 32)...)
	body = append(body, 0x00)                   // session id length
	body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher suites
	body = append(body, 0x01, 0x00)             // compression methods
	body = append(body, byte(len(extSNI)>>8), byte(len(extSNI)))
	body = append(body, extSNI...)
	hs := append([]byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

func TestTLSClientHelloSplitLandsInsideSNI(t *testing.T) {
	hello := buildClientHello("example.com")
	hostStart := bytes.Index(hello, []byte("example.com"))
	if hostStart < 0 {
		t.Fatal("test helper did not embed SNI")
	}
	cut := tlsClientHelloSplit(hello)
	if cut < hostStart || cut >= hostStart+len("example.com") {
		t.Fatalf("split offset %d is outside SNI host span [%d,%d)", cut, hostStart, hostStart+len("example.com"))
	}
	if got := tlsClientHelloSplit([]byte("GET / HTTP/1.1\r\n\r\n")); got != -1 {
		t.Fatalf("non-TLS input returned %d, want -1", got)
	}
}

func TestOOBInjectionKeepsStreamIntact(t *testing.T) {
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

	hello := buildClientHello("example.com")
	stream := append(append([]byte(nil), hello...), []byte("AFTER-HELLO")...)
	p := NewLocalProxy()
	br := bufio.NewReader(bytes.NewReader(stream))
	p.copyClientToUpstream(upstream, br)
	if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	select {
	case got := <-received:
		if !bytes.Equal(got, stream) {
			t.Fatalf("stream corrupted: got %d bytes, want %d", len(got), len(stream))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for stream")
	}
}
