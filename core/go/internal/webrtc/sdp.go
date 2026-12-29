package webrtc

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"time"
)

// Endpoint is one server endpoint from a upn://v2 profile: the address the
// client sends STUN to, the port, and the DTLS certificate fingerprint the
// client pins.
type Endpoint struct {
	Addr        string // IPv4 literal
	Port        int
	Fingerprint string // "sha-256 AA:BB:..."
}

// Validate checks that the endpoint can be used to synthesize a description.
func (e Endpoint) Validate() error {
	ip := net.ParseIP(e.Addr)
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("webrtc: endpoint address %q is not an IPv4 literal", e.Addr)
	}
	if e.Port < 1 || e.Port > 65535 {
		return fmt.Errorf("webrtc: endpoint port %d out of range", e.Port)
	}
	if len(NormalizeFingerprint(e.Fingerprint)) != len("sha-256 ")+32*3-1 {
		return fmt.Errorf("webrtc: endpoint fingerprint %q is not a sha-256 fingerprint", e.Fingerprint)
	}
	return nil
}

func sessionID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return strconv.FormatInt(int64(binary.BigEndian.Uint64(b[:])&0x7fffffffffffffff), 10)
}

// SynthesizeServerDescription returns the description of the server that the
// client builds locally from the profile: a data-channel-only SDP answer whose
// c=/m= port and a=candidate point at the endpoint, whose ICE credentials are
// the derived server values, and whose fingerprint is the pinned DTLS
// certificate.
//
// Nothing in this string is sent anywhere. The client feeds it to its own
// PeerConnection as the remote description.
//
// The a=candidate line is what actually gives pion the remote candidate:
// pion/webrtc only extracts remote candidates from a=candidate attributes and
// ignores the c= line and m= port of a remote description (verified in
// v4.2.32: extractICEDetailsFromMedia in sdp.go).
func SynthesizeServerDescription(ep Endpoint, srvUfrag, srvPwd string) string {
	fp := NormalizeFingerprint(ep.Fingerprint)
	sid := sessionID()
	port := strconv.Itoa(ep.Port)
	return "v=0\r\n" +
		"o=- " + sid + " 2 IN IP4 0.0.0.0\r\n" +
		"s=-\r\n" +
		"t=0 0\r\n" +
		"a=group:BUNDLE 0\r\n" +
		"a=msid-semantic:WMS *\r\n" +
		"m=application " + port + " UDP/DTLS/SCTP webrtc-datachannel\r\n" +
		"c=IN IP4 " + ep.Addr + "\r\n" +
		"a=ice-ufrag:" + srvUfrag + "\r\n" +
		"a=ice-pwd:" + srvPwd + "\r\n" +
		"a=fingerprint:" + fp + "\r\n" +
		"a=setup:passive\r\n" +
		"a=mid:0\r\n" +
		"a=sendrecv\r\n" +
		"a=sctp-port:5000\r\n" +
		"a=max-message-size:262144\r\n" +
		"a=candidate:1 1 udp 2122260223 " + ep.Addr + " " + port + " typ host ufrag " + srvUfrag + "\r\n" +
		"a=end-of-candidates\r\n"
}

// placeholderFingerprint is what the server writes into the client's
// description before the DTLS handshake. The server cannot know the client's
// ephemeral certificate in advance; it disables SDP fingerprint verification
// and instead compares the certificate it actually saw on the DTLS connection
// with the cli_fp field of the AUTH message (see VerifyAuth).
const placeholderFingerprint = "sha-256 00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00"

// SynthesizeClientDescription returns the description of the client that the
// server builds from the ufrag in the first STUN request. It is a
// data-channel-only SDP offer; the client's address is unknown to the server
// (the client initiates checks, the server learns its address from the STUN
// packet as a peer-reflexive candidate), so c= is 0.0.0.0 and the port is 9.
func SynthesizeClientDescription(cliUfrag, cliPwd string) string {
	sid := sessionID()
	return "v=0\r\n" +
		"o=- " + sid + " 2 IN IP4 0.0.0.0\r\n" +
		"s=-\r\n" +
		"t=0 0\r\n" +
		"a=group:BUNDLE 0\r\n" +
		"a=msid-semantic:WMS *\r\n" +
		"m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" +
		"c=IN IP4 0.0.0.0\r\n" +
		"a=ice-ufrag:" + cliUfrag + "\r\n" +
		"a=ice-pwd:" + cliPwd + "\r\n" +
		"a=fingerprint:" + placeholderFingerprint + "\r\n" +
		"a=setup:active\r\n" +
		"a=mid:0\r\n" +
		"a=sendrecv\r\n" +
		"a=sctp-port:5000\r\n" +
		"a=max-message-size:262144\r\n"
}

// nowUnix is a seam for tests.
var nowUnix = func() int64 { return time.Now().Unix() }
