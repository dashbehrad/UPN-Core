package smarttun

import "encoding/binary"

// DTLS constants used to recognise the records the shaper reshapes.
const (
	contentTypeChangeCipherSpec = 20
	contentTypeHandshake        = 22
	recordHeaderLen             = 13
	handshakeHeaderLen          = 12

	versionMajor = 0xfe
	versionMinor = 0xfd // DTLS 1.2; 0xfc is DTLS 1.0, both share the layout

	handshakeTypeClientHello = 1
)

// handshakeRecord is a parsed DTLS record that carries exactly one
// handshake fragment at epoch 0.
type handshakeRecord struct {
	// contentType is always contentTypeHandshake.
	contentType byte
	version     uint16
	epoch       uint16
	seq         [6]byte
	// handshake header fields (RFC 6347 §4.2.2).
	hsType     byte
	msgLen     uint32
	msgSeq     uint16
	fragOffset uint32
	fragLen    uint32
	// payload is the handshake fragment body.
	payload []byte
}

// parseHandshakeRecord parses buf as a DTLS record. It returns ok=false when
// buf is not exactly one epoch-0 handshake record that carries exactly one
// complete handshake fragment header and its fragment. Anything else (STUN,
// application data, CCS, several records in one datagram, an encrypted
// record, a truncated one) is left alone by the shaper.
func parseHandshakeRecord(buf []byte) (handshakeRecord, bool) {
	var r handshakeRecord
	if len(buf) < recordHeaderLen+handshakeHeaderLen {
		return r, false
	}
	if buf[0] != contentTypeHandshake || buf[1] != versionMajor || (buf[2] != versionMinor && buf[2] != 0xfc) {
		return r, false
	}
	epoch := binary.BigEndian.Uint16(buf[3:5])
	if epoch != 0 {
		return r, false
	}
	recLen := int(binary.BigEndian.Uint16(buf[11:13]))
	if recLen != len(buf)-recordHeaderLen {
		// Several records in one datagram or trailing bytes: pass through.
		return r, false
	}
	hs := buf[recordHeaderLen:]
	r.contentType = buf[0]
	r.version = binary.BigEndian.Uint16(buf[1:3])
	r.epoch = epoch
	copy(r.seq[:], buf[5:11])
	r.hsType = hs[0]
	r.msgLen = uint32(hs[1])<<16 | uint32(hs[2])<<8 | uint32(hs[3])
	r.msgSeq = binary.BigEndian.Uint16(hs[4:6])
	r.fragOffset = uint32(hs[6])<<16 | uint32(hs[7])<<8 | uint32(hs[8])
	r.fragLen = uint32(hs[9])<<16 | uint32(hs[10])<<8 | uint32(hs[11])
	if int(r.fragLen) != len(hs)-handshakeHeaderLen {
		// Not a single fragment per record (or trailing data): pass through.
		return r, false
	}
	if r.fragOffset+r.fragLen > r.msgLen {
		return r, false
	}
	r.payload = hs[handshakeHeaderLen:]
	return r, true
}

// complete reports whether this fragment is the last fragment of its
// message: offset + length == message length.
func (r handshakeRecord) complete() bool {
	return r.fragOffset+r.fragLen == r.msgLen
}

// FakeFromClientHello wraps a DTLS ClientHello message body (the bytes a
// MimickedClientHello.Marshal returns, without handshake header) in a DTLS 1.2
// handshake record with a complete, unfragmented handshake header. The result
// is a valid DTLS record that looks like the first flight of a browser
// handshake, which is what the "fake" strategy sends with a low TTL.
func FakeFromClientHello(body []byte) []byte {
	n := len(body)
	hs := make([]byte, 0, handshakeHeaderLen+n)
	hs = append(hs, handshakeTypeClientHello)
	hs = append(hs, byte(n>>16), byte(n>>8), byte(n))
	hs = append(hs, 0, 0) // message_seq
	hs = append(hs, 0, 0, 0)
	hs = append(hs, byte(n>>16), byte(n>>8), byte(n)) // fragment_length
	hs = append(hs, body...)
	rec := make([]byte, 0, recordHeaderLen+len(hs))
	rec = append(rec, contentTypeHandshake, versionMajor, versionMinor, 0, 0, 0, 0, 0, 0, 0, 0)
	rec = append(rec, byte(len(hs)>>8), byte(len(hs)))
	return append(rec, hs...)
}
