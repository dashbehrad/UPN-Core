package dpi

import (
	"bytes"
	"errors"
	"testing"
)

type memEmitter struct {
	writes [][]byte
	oobs   int
	sleeps int
}

func (m *memEmitter) Write(p []byte) error {
	m.writes = append(m.writes, append([]byte(nil), p...))
	return nil
}
func (m *memEmitter) OOB(byte) error { m.oobs++; return nil }
func (m *memEmitter) Sleep(int)      { m.sleeps++ }

func testClientHello() []byte {
	host := []byte("example.com")
	entry := append([]byte{0x00, byte(len(host) >> 8), byte(len(host))}, host...)
	list := append([]byte{byte(len(entry) >> 8), byte(len(entry))}, entry...)
	ext := append([]byte{0x00, 0x00, byte(len(list) >> 8), byte(len(list))}, list...)
	body := append([]byte{0x03, 0x03}, make([]byte, 32)...)
	body = append(body, 0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

// extractHandshake returns the concatenated TLS handshake payload from an
// emitted stream (skipping record headers) so we can prove the stream remains
// a valid ClientHello regardless of mutation.
func extractHandshake(t *testing.T, writes [][]byte) ([]byte, int) {
	t.Helper()
	stream := bytes.Join(writes, nil)
	var hs []byte
	pos := 0
	records := 0
	for pos < len(stream) {
		if pos+5 > len(stream) {
			t.Fatalf("truncated record header at %d", pos)
		}
		if stream[pos] != 0x16 {
			t.Fatalf("unexpected record type %#x at %d", stream[pos], pos)
		}
		n := int(stream[pos+3])<<8 | int(stream[pos+4])
		if pos+5+n > len(stream) {
			t.Fatalf("record length %d exceeds stream at %d", n, pos)
		}
		if n == 0 {
			pos += 5
			continue
		}
		hs = append(hs, stream[pos+5:pos+5+n]...)
		records++
		pos += 5 + n
	}
	return hs, records
}

func TestAllVectorsKeepValidClientHello(t *testing.T) {
	hello := testClientHello()
	for _, name := range Names() {
		vec := Lookup(name)
		em := &memEmitter{}
		ok := MutateClientHello(em, hello, vec)
		if vec.IsOff() {
			if ok {
				t.Fatalf("%s: expected passthrough", name)
			}
			continue
		}
		if !ok {
			t.Fatalf("%s: mutation not applied", name)
		}
		hs, records := extractHandshake(t, em.writes)
		want := hello[5:]
		if !bytes.Equal(hs, want) {
			t.Fatalf("%s: mutated stream does not reconstruct original ClientHello", name)
		}
		if (vec.OOBFirst || vec.OOBSecond || vec.MicroFragMin > 0 || vec.ReframeMode != "" || vec.SplitMode != "") && records == 0 {
			t.Fatalf("%s: no TLS records emitted", name)
		}
		if vec.OOBFirst && em.oobs == 0 {
			t.Fatalf("%s: expected at least one OOB byte", name)
		}
	}
}

func TestNormalizeAndUnknownNames(t *testing.T) {
	if Normalize("") != "auto" || Normalize("bogus") != "auto" {
		t.Fatal("unknown vectors should fall back to auto")
	}
	if Normalize("SNI-OOB") != "sni-oob" {
		t.Fatal("vector names should be case-insensitive")
	}
	if !Lookup("off").IsOff() {
		t.Fatal("off vector should be off")
	}
	if len(Names()) < 8 {
		t.Fatal("expected the full vector list")
	}
	_ = errors.New("keep errors import used")
}
