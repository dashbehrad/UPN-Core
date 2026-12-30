package webrtc

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/upn-network/upn/core/go/internal/transportiface"
)

// clientCounters are the client-side per-hop counters (the same names the
// server side uses in stats.go, plus probe/ping counters). They are exposed
// through Session.Stats and the controller's get_stats.
type clientCounters struct {
	tunTxFrames  atomic.Uint64
	tunTxBytes   atomic.Uint64
	tunTxDropped atomic.Uint64
	tunRxFrames  atomic.Uint64
	tunRxBytes   atomic.Uint64

	streamsOpened   atomic.Uint64
	streamsFailed   atomic.Uint64
	streamBytesUp   atomic.Uint64
	streamBytesDown atomic.Uint64

	dnsQueries  atomic.Uint64
	dnsFailures atomic.Uint64

	probesSent     atomic.Uint64
	probesOK       atomic.Uint64
	probesFailed   atomic.Uint64
	lastProbeRTTMs atomic.Uint64 // float64 bits
	ctrlPings      atomic.Uint64
	ctrlPongs      atomic.Uint64
	lastCtrlRTTMs  atomic.Uint64 // float64 bits
}

func storeFloat(dst *atomic.Uint64, v float64) { dst.Store(math.Float64bits(v)) }
func loadFloat(src *atomic.Uint64) float64     { return math.Float64frombits(src.Load()) }

// Done is closed when the session dies: Close was called, the peer connection
// failed or closed, or the server closed the ctrl/tun channels.
func (s *Session) Done() <-chan struct{} { return s.done }

func (s *Session) closeDone() { s.doneOnce.Do(func() { close(s.done) }) }

// peerGone is called from the channel close handlers: the server closed the
// session (or DTLS/SCTP failed). The controller's reconnect loop watches Done.
func (s *Session) peerGone(string) { s.closeDone() }

// deliverTun hands a packet received on the tun channel to the probe waiter
// (if any) and then to the OnTun callback.
func (s *Session) deliverTun(pkt []byte) {
	s.counters.tunRxFrames.Add(1)
	s.counters.tunRxBytes.Add(uint64(len(pkt)))
	s.probeMu.Lock()
	ch := s.probeCh
	s.probeMu.Unlock()
	if ch != nil {
		select {
		case ch <- append([]byte(nil), pkt...):
		default:
		}
	}
	s.mu.Lock()
	h := s.onTun
	s.mu.Unlock()
	if h != nil {
		h(pkt)
	}
}

// GatewayForVPNIP returns the tunnel gateway for a leased IPv4 address
// (x.y.z.1), which is the probe target.
func GatewayForVPNIP(vpnIP string) string {
	ip := net.ParseIP(vpnIP).To4()
	if ip == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.1", ip[0], ip[1], ip[2])
}

// gateway returns the tunnel gateway advertised by the server in AUTH_OK,
// falling back to the x.y.z.1 convention only when the server sends none
// (review M8).
func (s *Session) gateway() string {
	if s.Auth.Gateway != "" {
		return s.Auth.Gateway
	}
	return GatewayForVPNIP(s.Auth.VPNIP)
}

// Info returns the session identity.
func (s *Session) Info() transportiface.SessionInfo {
	return transportiface.SessionInfo{
		SessionID:   s.Auth.SessionID,
		Endpoint:    net.JoinHostPort(s.endpoint.Addr, strconv.Itoa(int(s.endpoint.Port))),
		VPNIP:       s.Auth.VPNIP,
		MTU:         s.Auth.MTU,
		DNS:         s.Auth.DNS,
		Gateway:     s.gateway(),
		ResumeToken: s.Auth.SessionToken,
		Slot:        s.slot,
	}
}

// Stats returns the client-side counters of this session.
func (s *Session) Stats() transportiface.Stats {
	c := &s.counters
	st := transportiface.Stats{
		Transport:       transportiface.TransportWebRTC,
		SessionID:       s.Auth.SessionID,
		VPNIP:           s.Auth.VPNIP,
		TunTxFrames:     c.tunTxFrames.Load(),
		TunTxBytes:      c.tunTxBytes.Load(),
		TunTxDropped:    c.tunTxDropped.Load(),
		TunRxFrames:     c.tunRxFrames.Load(),
		TunRxBytes:      c.tunRxBytes.Load(),
		StreamsOpened:   c.streamsOpened.Load(),
		StreamsFailed:   c.streamsFailed.Load(),
		StreamBytesUp:   c.streamBytesUp.Load(),
		StreamBytesDown: c.streamBytesDown.Load(),
		DNSQueries:      c.dnsQueries.Load(),
		DNSFailures:     c.dnsFailures.Load(),
		ProbesSent:      c.probesSent.Load(),
		ProbesOK:        c.probesOK.Load(),
		ProbesFailed:    c.probesFailed.Load(),
		CtrlPings:       c.ctrlPings.Load(),
		CtrlPongs:       c.ctrlPongs.Load(),
		LastProbeRTTMs:  loadFloat(&c.lastProbeRTTMs),
		LastCtrlRTTMs:   loadFloat(&c.lastCtrlRTTMs),
	}
	if !s.createdAt.IsZero() {
		st.SessionAgeMs = time.Since(s.createdAt).Milliseconds()
	}
	return st
}

// Ping measures an application-level round trip on the ctrl channel: it sends
// {"type":"ping","seq":n} and waits for the server's pong (answered only for
// authenticated sessions). It proves the authenticated control path, not the
// data plane.
func (s *Session) Ping(ctx context.Context) (time.Duration, error) {
	seq := s.pingSeq.Add(1)
	ch := make(chan pingReply, 1)
	s.pingMu.Lock()
	s.pingCh = ch
	s.pingMu.Unlock()
	defer func() {
		s.pingMu.Lock()
		if s.pingCh == ch {
			s.pingCh = nil
		}
		s.pingMu.Unlock()
	}()
	s.counters.ctrlPings.Add(1)
	start := time.Now()
	body, err := json.Marshal(map[string]any{"type": "ping", "seq": seq, "ts": start.Unix()})
	if err != nil {
		return 0, err
	}
	if err := s.ctrl.SendText(string(body)); err != nil {
		return 0, fmt.Errorf("webrtc: send ping: %w", err)
	}
	select {
	case r := <-ch:
		rtt := r.at.Sub(start)
		if rtt < 0 {
			rtt = 0
		}
		storeFloat(&s.counters.lastCtrlRTTMs, float64(rtt.Microseconds())/1000.0)
		return rtt, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-s.done:
		return 0, errors.New("webrtc: session closed during ping")
	}
}

const (
	probeRetryInterval = 300 * time.Millisecond
	probePayload       = "upn-webrtc-probe"
)

// Probe sends a real ICMP echo request from the leased address to the tunnel
// gateway over the tun channel and waits for the echo reply. The packet goes
// client -> tun channel -> server RawServer -> server TUN -> kernel -> server
// TUN -> RawServer -> tun channel -> client, so a reply proves the whole
// data plane, not just the authenticated control channel. It retries every
// 300 ms until ctx expires.
func (s *Session) Probe(ctx context.Context) (transportiface.ProbeResult, error) {
	src := net.ParseIP(s.Auth.VPNIP).To4()
	if src == nil {
		return transportiface.ProbeResult{}, errors.New("webrtc: probe needs an IPv4 lease")
	}
	gw := net.ParseIP(s.gateway()).To4()
	if gw == nil {
		return transportiface.ProbeResult{}, errors.New("webrtc: probe needs a gateway address")
	}
	ch := make(chan []byte, 16)
	s.probeMu.Lock()
	s.probeCh = ch
	s.probeMu.Unlock()
	defer func() {
		s.probeMu.Lock()
		if s.probeCh == ch {
			s.probeCh = nil
		}
		s.probeMu.Unlock()
	}()
	id := uint16(time.Now().UnixNano())
	if id == 0 {
		id = 1
	}
	var src4, gw4 [4]byte
	copy(src4[:], src)
	copy(gw4[:], gw)
	res := transportiface.ProbeResult{Target: gw.String()}
	for attempt := 1; ; attempt++ {
		seq := uint16(attempt)
		pkt := buildICMPEcho(src4, gw4, id, seq, []byte(probePayload))
		res.Attempts = attempt
		res.Bytes = len(pkt)
		s.counters.probesSent.Add(1)
		start := time.Now()
		if err := s.SendTun(pkt); err != nil && !errors.Is(err, ErrBackpressure) {
			s.counters.probesFailed.Add(1)
			return res, fmt.Errorf("webrtc: probe send: %w", err)
		}
		timer := time.NewTimer(probeRetryInterval)
		answered := false
		for !answered {
			select {
			case p := <-ch:
				if isICMPEchoReply(p, id, seq) {
					timer.Stop()
					rtt := time.Since(start)
					res.RTTMs = float64(rtt.Microseconds()) / 1000.0
					s.counters.probesOK.Add(1)
					storeFloat(&s.counters.lastProbeRTTMs, res.RTTMs)
					return res, nil
				}
			case <-timer.C:
				answered = true // no reply in this window: retry
			case <-ctx.Done():
				timer.Stop()
				s.counters.probesFailed.Add(1)
				return res, fmt.Errorf("webrtc: no in-tunnel probe answer after %d attempt(s): %w", attempt, ctx.Err())
			case <-s.done:
				timer.Stop()
				s.counters.probesFailed.Add(1)
				return res, errors.New("webrtc: session closed during probe")
			}
		}
	}
}

// buildICMPEcho builds an IPv4 packet carrying an ICMP echo request from src
// to dst with correct IPv4 header and ICMP checksums.
func buildICMPEcho(src, dst [4]byte, id, seq uint16, payload []byte) []byte {
	icmp := make([]byte, 8+len(payload))
	icmp[0] = 8 // echo request
	binary.BigEndian.PutUint16(icmp[4:6], id)
	binary.BigEndian.PutUint16(icmp[6:8], seq)
	copy(icmp[8:], payload)
	binary.BigEndian.PutUint16(icmp[2:4], checksum16(icmp))

	pkt := make([]byte, 20+len(icmp))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	binary.BigEndian.PutUint16(pkt[4:6], seq)
	pkt[8] = 64
	pkt[9] = 1 // ICMP
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[10:12], checksum16(pkt[:20]))
	copy(pkt[20:], icmp)
	return pkt
}

// isICMPEchoReply reports whether p is an IPv4 ICMP echo reply with the given
// identifier and sequence number.
func isICMPEchoReply(p []byte, id, seq uint16) bool {
	if len(p) < 28 || p[0]>>4 != 4 || p[9] != 1 || p[20] != 0 {
		return false
	}
	ihl := int(p[0]&0x0f) * 4
	if ihl < 20 || len(p) < ihl+8 {
		return false
	}
	return binary.BigEndian.Uint16(p[ihl+4:ihl+6]) == id && binary.BigEndian.Uint16(p[ihl+6:ihl+8]) == seq
}

func checksum16(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
