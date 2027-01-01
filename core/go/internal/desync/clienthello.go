package desync

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

const (
	// recordHeaderLen is the length of a TLS record header: type, version and
	// length.
	recordHeaderLen = 5
	// maxRecordPayload is the largest payload one TLS record can hold
	// (2^14 bytes).
	maxRecordPayload = 16384
	// maxRecordLen is the largest TLS record, header included.
	maxRecordLen = recordHeaderLen + maxRecordPayload

	// tlsRecordTypeHandshake is the TLS record type of a handshake message.
	tlsRecordTypeHandshake = 0x16
	// tlsHandshakeClientHello is the handshake type of a ClientHello.
	tlsHandshakeClientHello = 0x01

	// extServerName, extPadding and extPreSharedKey are the TLS extension
	// types of server_name, padding (RFC 7685) and pre_shared_key (RFC 8446
	// section 4.2.11).
	extServerName      = 0x0000
	extPadding         = 0x0015
	extPreSharedKey    = 0x0029
	maxSessionIDLen    = 32
	helloHeaderLen     = recordHeaderLen + 4
	helloFixedLen      = helloHeaderLen + 2 + 32 // record and handshake headers, legacy version, random
	sessionIDOffset    = helloFixedLen
	serverNameTypeHost = 0x00
)

// Errors returned by ParseClientHello and NewFakeClientHello.
var (
	// ErrNotClientHello is returned for a well-formed TLS record that does
	// not carry a ClientHello, such as an application data record or a
	// ServerHello.
	ErrNotClientHello = errors.New("desync: not a TLS ClientHello record")
	// ErrMalformedClientHello is returned for a record that claims to be a
	// ClientHello but is truncated or inconsistent.
	ErrMalformedClientHello = errors.New("desync: malformed TLS ClientHello")
	// ErrSNINotFound is returned by Plan for the sni split mode when the
	// ClientHello has no server_name extension.
	ErrSNINotFound = errors.New("desync: ClientHello has no SNI")
)

// malformedClientHello wraps ErrMalformedClientHello with a detail.
func malformedClientHello(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformedClientHello, fmt.Sprintf(format, args...))
}

// ClientHello is a parsed TLS ClientHello record.
type ClientHello struct {
	raw              []byte
	sniStart, sniEnd int
}

// ParseClientHello validates a single TLS record holding a ClientHello and
// locates its SNI host name. record may hold bytes after the record; only the
// record is parsed. A ClientHello without a server_name extension is valid:
// SNI returns "" and SNIOffset reports ok=false. A record that is not a TLS
// handshake record carrying a ClientHello returns ErrNotClientHello; a
// truncated or inconsistent one returns an error wrapping
// ErrMalformedClientHello.
func ParseClientHello(record []byte) (*ClientHello, error) {
	if len(record) < recordHeaderLen {
		return nil, malformedClientHello("record header needs %d bytes, got %d", recordHeaderLen, len(record))
	}
	if record[0] != tlsRecordTypeHandshake {
		return nil, fmt.Errorf("%w: record type 0x%02x", ErrNotClientHello, record[0])
	}
	if record[1] != 0x03 {
		return nil, fmt.Errorf("%w: record version 0x%02x%02x", ErrNotClientHello, record[1], record[2])
	}
	recLen := int(binary.BigEndian.Uint16(record[3:5]))
	if recLen < 4 {
		return nil, malformedClientHello("record payload of %d bytes cannot hold a handshake header", recLen)
	}
	if len(record) < recordHeaderLen+recLen {
		return nil, malformedClientHello("record needs %d bytes, got %d", recordHeaderLen+recLen, len(record))
	}
	raw := record[:recordHeaderLen+recLen]
	if raw[recordHeaderLen] != tlsHandshakeClientHello {
		return nil, fmt.Errorf("%w: handshake type 0x%02x", ErrNotClientHello, raw[recordHeaderLen])
	}
	hsLen := int(raw[recordHeaderLen+1])<<16 | int(raw[recordHeaderLen+2])<<8 | int(raw[recordHeaderLen+3])
	if hsLen+4 != recLen {
		return nil, malformedClientHello("handshake length %d does not match record payload %d", hsLen, recLen)
	}

	// body: legacy_version(2), random(32), session_id, cipher_suites,
	// compression_methods, extensions.
	body := raw[helloHeaderLen:]
	if len(body) < 2+32+1 {
		return nil, malformedClientHello("client hello of %d bytes is too short", len(body))
	}
	p := 2 + 32
	sidLen := int(body[p])
	p++
	if sidLen > maxSessionIDLen {
		return nil, malformedClientHello("session ID of %d bytes is longer than %d", sidLen, maxSessionIDLen)
	}
	if p+sidLen > len(body) {
		return nil, malformedClientHello("session ID overruns the hello")
	}
	p += sidLen

	if p+2 > len(body) {
		return nil, malformedClientHello("cipher suites length is missing")
	}
	csLen := int(binary.BigEndian.Uint16(body[p:]))
	p += 2
	if csLen < 2 || csLen%2 != 0 {
		return nil, malformedClientHello("cipher suites length %d is not a positive even number", csLen)
	}
	if p+csLen > len(body) {
		return nil, malformedClientHello("cipher suites overrun the hello")
	}
	p += csLen

	if p+1 > len(body) {
		return nil, malformedClientHello("compression methods length is missing")
	}
	cmLen := int(body[p])
	p++
	if cmLen < 1 {
		return nil, malformedClientHello("no compression methods")
	}
	if p+cmLen > len(body) {
		return nil, malformedClientHello("compression methods overrun the hello")
	}
	p += cmLen

	hello := &ClientHello{raw: bytes.Clone(raw)}
	if p == len(body) {
		// A TLS 1.2 ClientHello without extensions is valid.
		return hello, nil
	}
	if p+2 > len(body) {
		return nil, malformedClientHello("extensions length is missing")
	}
	extsLen := int(binary.BigEndian.Uint16(body[p:]))
	p += 2
	if p+extsLen != len(body) {
		return nil, malformedClientHello("extensions length %d does not match the hello", extsLen)
	}
	for q := p; q < len(body); {
		if q+4 > len(body) {
			return nil, malformedClientHello("truncated extension header")
		}
		typ := binary.BigEndian.Uint16(body[q:])
		n := int(binary.BigEndian.Uint16(body[q+2:]))
		q += 4
		if q+n > len(body) {
			return nil, malformedClientHello("extension 0x%04x of %d bytes overruns the hello", typ, n)
		}
		if typ == extServerName && hello.sniStart == hello.sniEnd {
			if err := hello.parseServerName(body[q:q+n], helloHeaderLen+q); err != nil {
				return nil, err
			}
		}
		q += n
	}
	return hello, nil
}

// parseServerName parses the body of a server_name extension and records the
// host name offsets. base is the absolute offset of data inside the record.
// An extension without a host_name entry leaves the SNI empty.
func (c *ClientHello) parseServerName(data []byte, base int) error {
	if len(data) < 2 {
		return malformedClientHello("server_name extension of %d bytes is too short", len(data))
	}
	listLen := int(binary.BigEndian.Uint16(data))
	if listLen != len(data)-2 {
		return malformedClientHello("server_name list length %d does not match the extension of %d bytes", listLen, len(data))
	}
	for q := 2; q < len(data); {
		if q+3 > len(data) {
			return malformedClientHello("truncated server_name entry")
		}
		nameType := data[q]
		nameLen := int(binary.BigEndian.Uint16(data[q+1:]))
		q += 3
		if q+nameLen > len(data) {
			return malformedClientHello("server_name entry of %d bytes overruns the extension", nameLen)
		}
		if nameType == serverNameTypeHost && nameLen > 0 {
			c.sniStart = base + q
			c.sniEnd = base + q + nameLen
			return nil
		}
		q += nameLen
	}
	return nil
}

// SNI returns the host name of the server_name extension, or "" when the
// hello has none.
func (c *ClientHello) SNI() string {
	if c == nil || c.sniStart == c.sniEnd {
		return ""
	}
	return string(c.raw[c.sniStart:c.sniEnd])
}

// SNIOffset returns the offsets of the host name inside Raw: raw[start:end] is
// the host name value alone, without the extension header or the name list
// fields. ok is false when the hello has no SNI.
func (c *ClientHello) SNIOffset() (start, end int, ok bool) {
	if c == nil || c.sniStart == c.sniEnd {
		return 0, 0, false
	}
	return c.sniStart, c.sniEnd, true
}

// Len returns the length of the record in bytes.
func (c *ClientHello) Len() int {
	if c == nil {
		return 0
	}
	return len(c.raw)
}

// Raw returns a copy of the record.
func (c *ClientHello) Raw() []byte {
	if c == nil {
		return nil
	}
	return bytes.Clone(c.raw)
}

// errHelloRecorded stops the TLS handshake once the ClientHello is written.
var errHelloRecorded = errors.New("desync: client hello recorded")

// helloRecorder is a net.Conn that keeps what the TLS client writes and fails
// every call, so that the handshake stops right after the ClientHello.
type helloRecorder struct {
	buf bytes.Buffer
}

func (r *helloRecorder) Write(p []byte) (int, error) {
	r.buf.Write(p)
	return 0, errHelloRecorded
}

func (r *helloRecorder) Read([]byte) (int, error)         { return 0, errHelloRecorded }
func (r *helloRecorder) Close() error                     { return nil }
func (r *helloRecorder) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (r *helloRecorder) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (r *helloRecorder) SetDeadline(time.Time) error      { return nil }
func (r *helloRecorder) SetReadDeadline(time.Time) error  { return nil }
func (r *helloRecorder) SetWriteDeadline(time.Time) error { return nil }

// BuildClientHello returns the ClientHello record that crypto/tls sends to
// host: ALPN h2 and http/1.1, TLS 1.2 to 1.3, a fresh random and key share.
// An IP literal host gets no SNI, as browsers send none for one. curves
// selects the key exchange groups; nil keeps crypto/tls's defaults.
func BuildClientHello(host string, curves []tls.CurveID) (*ClientHello, error) {
	rec := &helloRecorder{}
	conn := tls.Client(rec, &tls.Config{
		ServerName:       host,
		NextProtos:       []string{"h2", "http/1.1"},
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	})
	if err := conn.HandshakeContext(context.Background()); !errors.Is(err, errHelloRecorded) {
		return nil, fmt.Errorf("desync: build ClientHello: %w", err)
	}
	hello, err := ParseClientHello(rec.buf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("desync: build ClientHello: %w", err)
	}
	return hello, nil
}

// NewFakeClientHello returns one TLS handshake record holding a ClientHello
// for sni with X25519 as its only key exchange, padded with the padding
// extension (RFC 7685) to size bytes. When size is not larger than the
// unpadded record, that record is returned unchanged. size is capped at one
// record (recordHeaderLen + maxRecordPayload bytes). A padding of 1 to 3 bytes
// is shorter than an empty padding extension, so the session ID gives up the
// extra bytes; when it has too few bytes for that, an error is returned. sni
// must be a host name: crypto/tls leaves the SNI out for an empty or IP
// literal name, so those are rejected.
func NewFakeClientHello(sni string, size int) ([]byte, error) {
	if err := validateFakeSNI(sni); err != nil {
		return nil, err
	}
	hello, err := BuildClientHello(sni, []tls.CurveID{tls.X25519})
	if err != nil {
		return nil, err
	}
	if got := hello.SNI(); got != sni {
		return nil, fmt.Errorf("%w: %q was sent as %q", ErrInvalidFakeSNI, sni, got)
	}
	rec := hello.raw
	if size > maxRecordLen {
		size = maxRecordLen
	}
	if size <= len(rec) {
		return bytes.Clone(rec), nil
	}
	return padClientHello(rec, size-len(rec))
}

// padClientHello returns the ClientHello record rec grown by pad bytes through
// the padding extension. An existing padding extension is grown; otherwise one
// is appended as the last extension. pre_shared_key must stay the last
// extension (RFC 8446 section 4.2.11), so a hello with one is rejected. A
// padding extension takes 4 bytes for its type and length; when pad is 1 to 3,
// the session ID is shortened by 4-pad bytes so the record still grows by
// exactly pad bytes.
func padClientHello(rec []byte, pad int) ([]byte, error) {
	if pad <= 0 {
		return bytes.Clone(rec), nil
	}
	if len(rec) <= sessionIDOffset {
		return nil, malformedClientHello("hello of %d bytes has no session ID field", len(rec))
	}
	sidLen := int(rec[sessionIDOffset])
	if sidLen > maxSessionIDLen || sessionIDOffset+1+sidLen > len(rec) {
		return nil, malformedClientHello("session ID of %d bytes overruns the hello", sidLen)
	}
	sessionID := rec[sessionIDOffset+1 : sessionIDOffset+1+sidLen]

	// Skip the cipher suites and compression methods to find the extensions.
	p := sessionIDOffset + 1 + sidLen
	middleStart := p
	if p+2 > len(rec) {
		return nil, malformedClientHello("cipher suites length is missing")
	}
	p += 2 + int(binary.BigEndian.Uint16(rec[p:]))
	if p+1 > len(rec) {
		return nil, malformedClientHello("compression methods length is missing")
	}
	p += 1 + int(rec[p])
	if p > len(rec) {
		return nil, malformedClientHello("compression methods overrun the hello")
	}
	middle := rec[middleStart:p]

	var exts []byte
	if p < len(rec) {
		if p+2 > len(rec) {
			return nil, malformedClientHello("extensions length is missing")
		}
		extsLen := int(binary.BigEndian.Uint16(rec[p:]))
		p += 2
		if p+extsLen != len(rec) {
			return nil, malformedClientHello("extensions length %d does not match the hello", extsLen)
		}
		exts = rec[p:]
	}

	paddingAt := -1
	for q := 0; q < len(exts); {
		if q+4 > len(exts) {
			return nil, malformedClientHello("truncated extension header")
		}
		typ := binary.BigEndian.Uint16(exts[q:])
		n := int(binary.BigEndian.Uint16(exts[q+2:]))
		if q+4+n > len(exts) {
			return nil, malformedClientHello("extension 0x%04x of %d bytes overruns the hello", typ, n)
		}
		switch typ {
		case extPreSharedKey:
			return nil, errors.New("desync: pad ClientHello: the hello has a pre_shared_key extension")
		case extPadding:
			if paddingAt < 0 {
				paddingAt = q
			}
		}
		q += 4 + n
	}

	var newExts []byte
	switch {
	case paddingAt >= 0:
		n := int(binary.BigEndian.Uint16(exts[paddingAt+2:]))
		end := paddingAt + 4 + n
		newExts = make([]byte, 0, len(exts)+pad)
		newExts = append(newExts, exts[:end]...)
		newExts = append(newExts, make([]byte, pad)...)
		newExts = append(newExts, exts[end:]...)
		binary.BigEndian.PutUint16(newExts[paddingAt+2:], uint16(n+pad))
	case pad >= 4:
		newExts = make([]byte, 0, len(exts)+pad)
		newExts = append(newExts, exts...)
		newExts = binary.BigEndian.AppendUint16(newExts, extPadding)
		newExts = binary.BigEndian.AppendUint16(newExts, uint16(pad-4))
		newExts = append(newExts, make([]byte, pad-4)...)
	default:
		shrink := 4 - pad
		if len(sessionID) < shrink {
			return nil, fmt.Errorf("desync: pad ClientHello: a session ID of %d bytes cannot give up %d bytes", len(sessionID), shrink)
		}
		sessionID = sessionID[shrink:]
		newExts = make([]byte, 0, len(exts)+4)
		newExts = append(newExts, exts...)
		newExts = append(newExts, byte(extPadding>>8), byte(extPadding), 0, 0)
	}

	out := make([]byte, 0, len(rec)+pad)
	out = append(out, rec[:sessionIDOffset]...)
	out = append(out, byte(len(sessionID)))
	out = append(out, sessionID...)
	out = append(out, middle...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(newExts)))
	out = append(out, newExts...)
	if len(out) > maxRecordLen {
		return nil, fmt.Errorf("desync: pad ClientHello: padded hello of %d bytes exceeds one record", len(out))
	}
	binary.BigEndian.PutUint16(out[3:5], uint16(len(out)-recordHeaderLen))
	hsLen := len(out) - recordHeaderLen - 4
	out[recordHeaderLen+1] = byte(hsLen >> 16)
	out[recordHeaderLen+2] = byte(hsLen >> 8)
	out[recordHeaderLen+3] = byte(hsLen)
	return out, nil
}
