package desync

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

// mustHello builds a ClientHello record for host and fails the test on error.
func mustHello(t *testing.T, host string) *ClientHello {
	t.Helper()
	hello, err := BuildClientHello(host, nil)
	if err != nil {
		t.Fatalf("BuildClientHello(%q): %v", host, err)
	}
	return hello
}

// mustHelloRaw is mustHello's record bytes.
func mustHelloRaw(t *testing.T, host string) []byte {
	t.Helper()
	return mustHello(t, host).Raw()
}

// testExt is one extension of a ClientHello record, as testExtensions sees it.
type testExt struct {
	typ uint16
	len int
}

// testExtensions walks the extensions of a complete ClientHello record and
// returns their types and lengths.
func testExtensions(t *testing.T, rec []byte) []testExt {
	t.Helper()
	if len(rec) <= sessionIDOffset {
		t.Fatalf("record of %d bytes has no session ID field", len(rec))
	}
	p := sessionIDOffset
	sidLen := int(rec[p])
	p += 1 + sidLen
	if p+2 > len(rec) {
		t.Fatalf("record ends before the cipher suites")
	}
	p += 2 + int(binary.BigEndian.Uint16(rec[p:]))
	if p+1 > len(rec) {
		t.Fatalf("record ends before the compression methods")
	}
	p += 1 + int(rec[p])
	if p+2 > len(rec) {
		t.Fatalf("record ends before the extensions")
	}
	extsLen := int(binary.BigEndian.Uint16(rec[p:]))
	p += 2
	if p+extsLen != len(rec) {
		t.Fatalf("extensions length %d does not match the record (%d bytes left)", extsLen, len(rec)-p)
	}
	var exts []testExt
	for q := p; q < len(rec); {
		if q+4 > len(rec) {
			t.Fatalf("truncated extension header at %d", q)
		}
		typ := binary.BigEndian.Uint16(rec[q:])
		n := int(binary.BigEndian.Uint16(rec[q+2:]))
		if q+4+n > len(rec) {
			t.Fatalf("extension 0x%04x of %d bytes overruns the record", typ, n)
		}
		exts = append(exts, testExt{typ: typ, len: n})
		q += 4 + n
	}
	return exts
}

func TestBuildClientHelloRoundTrip(t *testing.T) {
	for _, host := range []string{"example.com", "www.google.com", "a.b.c.example.org"} {
		t.Run(host, func(t *testing.T) {
			hello, err := BuildClientHello(host, nil)
			if err != nil {
				t.Fatalf("BuildClientHello: %v", err)
			}
			if got := hello.SNI(); got != host {
				t.Errorf("SNI() = %q, want %q", got, host)
			}
			raw := hello.Raw()
			if hello.Len() != len(raw) {
				t.Errorf("Len() = %d, want %d", hello.Len(), len(raw))
			}
			start, end, ok := hello.SNIOffset()
			if !ok {
				t.Fatal("SNIOffset: ok = false, want true")
			}
			if start < 0 || end > len(raw) || start >= end {
				t.Fatalf("SNIOffset = (%d, %d) outside the %d-byte record", start, end, len(raw))
			}
			if got := string(raw[start:end]); got != host {
				t.Errorf("raw[start:end] = %q, want %q", got, host)
			}
			if !bytes.Equal(raw, hello.Raw()) {
				t.Error("Raw() returned different bytes on a second call")
			}
			// Raw returns a copy: changing it must not change the hello.
			raw[start] = 'X'
			if got := hello.SNI(); got != host {
				t.Errorf("SNI() = %q after changing the Raw() copy, want %q", got, host)
			}

			again, err := ParseClientHello(hello.Raw())
			if err != nil {
				t.Fatalf("ParseClientHello: %v", err)
			}
			if got := again.SNI(); got != host {
				t.Errorf("parsed SNI = %q, want %q", got, host)
			}
			s2, e2, ok2 := again.SNIOffset()
			if !ok2 || s2 != start || e2 != end {
				t.Errorf("parsed SNIOffset = (%d, %d, %v), want (%d, %d, true)", s2, e2, ok2, start, end)
			}
		})
	}
}

func TestParseClientHelloWithoutSNI(t *testing.T) {
	// crypto/tls leaves the SNI out of a hello for an IP literal, as browsers
	// do; that is a valid hello without an SNI.
	hello := mustHello(t, "1.1.1.1")
	if got := hello.SNI(); got != "" {
		t.Errorf("SNI() = %q, want empty", got)
	}
	if start, end, ok := hello.SNIOffset(); ok || start != 0 || end != 0 {
		t.Errorf("SNIOffset() = (%d, %d, %v), want (0, 0, false)", start, end, ok)
	}
	again, err := ParseClientHello(hello.Raw())
	if err != nil {
		t.Fatalf("ParseClientHello: %v", err)
	}
	if again.SNI() != "" {
		t.Errorf("parsed SNI = %q, want empty", again.SNI())
	}
}

func TestParseClientHelloIgnoresTrailingBytes(t *testing.T) {
	hello := mustHello(t, "example.com")
	rec := append(hello.Raw(), []byte("trailing application data")...)
	parsed, err := ParseClientHello(rec)
	if err != nil {
		t.Fatalf("ParseClientHello: %v", err)
	}
	if parsed.Len() != hello.Len() {
		t.Errorf("Len() = %d, want %d (trailing bytes excluded)", parsed.Len(), hello.Len())
	}
	if parsed.SNI() != "example.com" {
		t.Errorf("SNI() = %q, want example.com", parsed.SNI())
	}
}

func TestParseClientHelloErrors(t *testing.T) {
	valid := mustHello(t, "example.com").Raw()
	clone := func() []byte { return bytes.Clone(valid) }

	// Offsets used to corrupt fields of the valid hello.
	sidLen := int(valid[sessionIDOffset])
	csLenOff := sessionIDOffset + 1 + sidLen
	csLen := int(binary.BigEndian.Uint16(valid[csLenOff:]))
	cmLenOff := csLenOff + 2 + csLen
	cmLen := int(valid[cmLenOff])
	extLenOff := cmLenOff + 1 + cmLen
	sniStart, _, ok := mustParse(t, valid).SNIOffset()
	if !ok {
		t.Fatal("valid hello has no SNI")
	}
	sniExtStart := sniStart - 9 // extension type(2), length(2), list length(2), name type(1), name length(2)

	tests := []struct {
		name  string
		input []byte
		want  error
	}{
		{
			name:  "empty",
			input: []byte{},
			want:  ErrMalformedClientHello,
		},
		{
			name:  "short header",
			input: []byte{0x16, 0x03, 0x01},
			want:  ErrMalformedClientHello,
		},
		{
			name:  "plain HTTP",
			input: []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
			want:  ErrNotClientHello,
		},
		{
			name:  "application data record",
			input: append([]byte{0x17}, valid[1:]...),
			want:  ErrNotClientHello,
		},
		{
			name:  "change cipher spec record",
			input: append([]byte{0x14}, valid[1:]...),
			want:  ErrNotClientHello,
		},
		{
			name: "server hello handshake type",
			input: func() []byte {
				b := clone()
				b[recordHeaderLen] = 0x02
				return b
			}(),
			want: ErrNotClientHello,
		},
		{
			name: "record version not 3.x",
			input: func() []byte {
				b := clone()
				b[1] = 0x02
				return b
			}(),
			want: ErrNotClientHello,
		},
		{
			name:  "truncated payload",
			input: valid[:len(valid)-1],
			want:  ErrMalformedClientHello,
		},
		{
			name: "record length beyond the input",
			input: func() []byte {
				b := clone()
				binary.BigEndian.PutUint16(b[3:5], uint16(len(b)))
				return b
			}(),
			want: ErrMalformedClientHello,
		},
		{
			name: "zero record length",
			input: func() []byte {
				b := clone()
				binary.BigEndian.PutUint16(b[3:5], 0)
				return b
			}(),
			want: ErrMalformedClientHello,
		},
		{
			name: "handshake length mismatch",
			input: func() []byte {
				b := clone()
				b[recordHeaderLen+1] = 0x7f
				return b
			}(),
			want: ErrMalformedClientHello,
		},
		{
			name: "odd cipher suites length",
			input: func() []byte {
				b := clone()
				binary.BigEndian.PutUint16(b[csLenOff:], 1)
				return b
			}(),
			want: ErrMalformedClientHello,
		},
		{
			name: "cipher suites overrun",
			input: func() []byte {
				b := clone()
				binary.BigEndian.PutUint16(b[csLenOff:], 0xfffe)
				return b
			}(),
			want: ErrMalformedClientHello,
		},
		{
			name: "no compression methods",
			input: func() []byte {
				b := clone()
				b[cmLenOff] = 0
				return b
			}(),
			want: ErrMalformedClientHello,
		},
		{
			name: "extensions length mismatch",
			input: func() []byte {
				b := clone()
				binary.BigEndian.PutUint16(b[extLenOff:], 0xffff)
				return b
			}(),
			want: ErrMalformedClientHello,
		},
		{
			name: "session ID too long",
			input: func() []byte {
				b := clone()
				b[sessionIDOffset] = 33
				return b
			}(),
			want: ErrMalformedClientHello,
		},
		{
			name: "SNI extension too short",
			input: func() []byte {
				b := clone()
				binary.BigEndian.PutUint16(b[sniExtStart+2:], 3)
				return b
			}(),
			want: ErrMalformedClientHello,
		},
		{
			name: "SNI name length overruns the extension",
			input: func() []byte {
				b := clone()
				binary.BigEndian.PutUint16(b[sniStart-2:], 0xff)
				return b
			}(),
			want: ErrMalformedClientHello,
		},
		{
			name: "SNI list length mismatch",
			input: func() []byte {
				b := clone()
				binary.BigEndian.PutUint16(b[sniStart-5:], 1)
				return b
			}(),
			want: ErrMalformedClientHello,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hello, err := ParseClientHello(tc.input)
			if err == nil {
				t.Fatalf("ParseClientHello succeeded, want %v", tc.want)
			}
			if !errors.Is(err, tc.want) {
				t.Errorf("error = %v, want %v", err, tc.want)
			}
			if hello != nil {
				t.Errorf("ParseClientHello returned a hello alongside error %v", err)
			}
		})
	}
}

// mustParse parses rec and fails the test on error.
func mustParse(t *testing.T, rec []byte) *ClientHello {
	t.Helper()
	hello, err := ParseClientHello(rec)
	if err != nil {
		t.Fatalf("ParseClientHello: %v", err)
	}
	return hello
}

func TestNewFakeClientHelloSizes(t *testing.T) {
	const wantSNI = "www.google.com"
	base, err := BuildClientHello(wantSNI, []tls.CurveID{tls.X25519})
	if err != nil {
		t.Fatalf("BuildClientHello: %v", err)
	}
	unpadded := base.Len()

	sizes := []int{
		0, 1, unpadded - 1, unpadded,
		unpadded + 1, unpadded + 2, unpadded + 3, unpadded + 4, unpadded + 5, unpadded + 6,
		unpadded + 100, 1500, maxRecordLen - 1, maxRecordLen, maxRecordLen + 1, maxRecordLen + 1000,
	}
	for _, size := range sizes {
		wantLen := unpadded
		if size > unpadded {
			wantLen = min(size, maxRecordLen)
		}
		fake, err := NewFakeClientHello(wantSNI, size)
		if err != nil {
			t.Fatalf("NewFakeClientHello(size=%d): %v", size, err)
		}
		if len(fake) != wantLen {
			t.Errorf("NewFakeClientHello(size=%d) returned %d bytes, want %d", size, len(fake), wantLen)
			continue
		}
		parsed, err := ParseClientHello(fake)
		if err != nil {
			t.Errorf("NewFakeClientHello(size=%d): ParseClientHello: %v", size, err)
			continue
		}
		if parsed.Len() != len(fake) {
			t.Errorf("NewFakeClientHello(size=%d): parsed length %d, want %d", size, parsed.Len(), len(fake))
		}
		if got := parsed.SNI(); got != wantSNI {
			t.Errorf("NewFakeClientHello(size=%d): SNI = %q, want %q", size, got, wantSNI)
		}
		if size <= unpadded {
			continue
		}
		// The padding extension is the last extension and carries the growth
		// that the session ID shrink did not cover.
		exts := testExtensions(t, fake)
		if len(exts) == 0 {
			t.Errorf("NewFakeClientHello(size=%d): no extensions", size)
			continue
		}
		last := exts[len(exts)-1]
		if last.typ != extPadding {
			t.Errorf("NewFakeClientHello(size=%d): last extension is 0x%04x, want padding 0x%04x", size, last.typ, extPadding)
		}
		wantPad := max(wantLen-unpadded-4, 0)
		if last.len != wantPad {
			t.Errorf("NewFakeClientHello(size=%d): padding extension of %d bytes, want %d", size, last.len, wantPad)
		}
	}
}

func TestNewFakeClientHelloSNIDiffers(t *testing.T) {
	realHello := mustHello(t, "example.com")
	fake, err := NewFakeClientHello("www.google.com", realHello.Len())
	if err != nil {
		t.Fatalf("NewFakeClientHello: %v", err)
	}
	if len(fake) != realHello.Len() {
		t.Fatalf("fake hello of %d bytes, want %d", len(fake), realHello.Len())
	}
	parsed := mustParse(t, fake)
	if got := parsed.SNI(); got != "www.google.com" {
		t.Errorf("fake SNI = %q, want www.google.com", got)
	}
	// The record and handshake headers match (same length), the random does not.
	if bytes.Equal(fake[11:43], realHello.Raw()[11:43]) {
		t.Error("fake hello repeats the random of the real hello")
	}
	if bytes.Equal(fake, realHello.Raw()) {
		t.Error("fake hello equals the real hello")
	}
	// The fake hello is built with X25519 as its only key share: it has a
	// supported_groups and a key_share extension, as any TLS 1.3 hello does.
	exts := testExtensions(t, fake)
	var haveKeyShare bool
	for _, e := range exts {
		if e.typ == 0x0033 { // key_share
			haveKeyShare = true
		}
	}
	if !haveKeyShare {
		t.Error("fake hello has no key_share extension")
	}
}

func TestNewFakeClientHelloInvalidSNI(t *testing.T) {
	for _, sni := range []string{"", "1.1.1.1", "::1", "2001:db8::1", "bad host", "bad\x00host", "example.com.", strings.Repeat("a", 254)} {
		if _, err := NewFakeClientHello(sni, 1500); !errors.Is(err, ErrInvalidFakeSNI) {
			t.Errorf("NewFakeClientHello(%q) error = %v, want ErrInvalidFakeSNI", sni, err)
		}
	}
}
