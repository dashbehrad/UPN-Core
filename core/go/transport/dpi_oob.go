package transport

import (
	"bufio"
	"io"
	"math/rand"
	"net"
	"time"

	"github.com/upn-network/upn/core/go/internal/dpi"
)

// underlyingTCP unwraps wrapper connections (WebSocket streams) to the TCP
// connection that carries the tunnel.
func underlyingTCP(conn net.Conn) *net.TCPConn {
	if tcp, ok := conn.(*net.TCPConn); ok {
		return tcp
	}
	if wrapped, ok := conn.(interface{ UnderlyingConn() net.Conn }); ok {
		return underlyingTCP(wrapped.UnderlyingConn())
	}
	return nil
}

// readFirstFlight reads the first application bytes from br, waiting for a
// complete TLS record when the stream starts with a TLS handshake record.
func readFirstFlight(br *bufio.Reader, buf []byte) int {
	n, err := br.Read(buf)
	if n <= 0 {
		return n
	}
	if n < 5 || buf[0] != 0x16 || buf[1] != 0x03 {
		return n
	}
	need := 5 + (int(buf[3])<<8 | int(buf[4]))
	if need <= 5 || need > len(buf) {
		return n
	}
	for n < need && err == nil {
		m, rerr := br.Read(buf[n:need])
		if m > 0 {
			n += m
		}
		if rerr != nil {
			break
		}
		err = rerr
	}
	return n
}

type connEmitter struct {
	conn net.Conn
}

func (e *connEmitter) Write(p []byte) error {
	_, err := e.conn.Write(p)
	return err
}

func (e *connEmitter) OOB(b byte) error { return sendOOB(e.conn, b) }

func (e *connEmitter) Sleep(ms int) {
	if ms > 0 {
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
}

func (p *LocalProxy) currentDPI() dpi.Vector {
	p.mu.Lock()
	name := p.dpiVectorName
	p.mu.Unlock()
	return dpi.Lookup(name)
}

// copyClientToUpstream relays the local client stream to the tunnel, applying
// the configured DPI-evasion mutation to the first TLS ClientHello flight and
// pacing/OOB shielding to the following uplink bytes.
func (p *LocalProxy) copyClientToUpstream(upstream net.Conn, br *bufio.Reader) error {
	// s-N streams are SCTP messages inside DTLS: there is no TCP urgent byte
	// or TCP segment to shape, and the legacy DPI-evasion vectors are removed
	// at M8. Relay the bytes untouched.
	if _, ok := upstream.(*streamConn); ok {
		_, err := io.Copy(&countingWriter{w: upstream, counter: &p.txBytes}, br)
		return err
	}
	vec := p.currentDPI()
	buf := make([]byte, 32*1024)
	n := readFirstFlight(br, buf)
	em := &connEmitter{conn: upstream}
	if n > 0 {
		first := buf[:n]
		p.txBytes.Add(uint64(n))
		if vec.IsOff() || !dpi.MutateClientHello(em, first, vec) {
			if _, err := upstream.Write(first); err != nil {
				return err
			}
		}
	}
	if vec.IsOff() || (vec.UplinkPacingBytes <= 0 && !vec.UplinkOOB) {
		_, err := io.Copy(&countingWriter{w: upstream, counter: &p.txBytes}, br)
		return err
	}
	p.copyUplinkShield(upstream, br, vec)
	return nil
}

// copyUplinkShield fragments and paces the start of the post-ClientHello
// uplink (anti flow-stall / MSS-style sizing) and optionally injects one more
// urgent byte, matching the bridge uplink shielding in Alan-RIP-Dpi.
func (p *LocalProxy) copyUplinkShield(upstream net.Conn, br *bufio.Reader, vec dpi.Vector) {
	oobDone := !vec.UplinkOOB
	remaining := vec.UplinkPacingBytes
	buf := make([]byte, 32*1024)
	for remaining != 0 || !oobDone {
		n, err := br.Read(buf)
		if n > 0 {
			data := buf[:n]
			if !oobDone {
				if len(data) > 64 {
					split := len(data) / 2
					if _, werr := upstream.Write(data[:split]); werr != nil {
						return
					}
					p.txBytes.Add(uint64(split))
					_ = sendOOB(upstream, byte('A'+rand.Intn(26)))
					oobDone = true
					data = data[split:]
				} else {
					oobDone = true
				}
			}
			limit := len(data)
			if remaining > 0 && limit > remaining {
				limit = remaining
			}
			pos := 0
			chunks := 0
			for pos < limit {
				min := vec.UplinkChunkMin
				if min <= 0 {
					min = 880
				}
				max := vec.UplinkChunkMax
				if max < min {
					max = min
				}
				step := min
				if max > min {
					step += rand.Intn(max - min + 1)
				}
				if step > limit-pos {
					step = limit - pos
				}
				if _, werr := upstream.Write(data[pos : pos+step]); werr != nil {
					return
				}
				pos += step
				chunks++
				if pos < limit && chunks%3 == 0 {
					time.Sleep(400 * time.Microsecond)
				}
			}
			p.txBytes.Add(uint64(limit))
			if remaining > 0 {
				remaining -= limit
			}
			if pos < len(data) {
				if _, werr := upstream.Write(data[pos:]); werr != nil {
					return
				}
				p.txBytes.Add(uint64(len(data) - pos))
			}
			if remaining == 0 && oobDone {
				break
			}
		}
		if err != nil {
			return
		}
	}
	_, _ = io.Copy(&countingWriter{w: upstream, counter: &p.txBytes}, br)
}

// SetDPIVector selects the DPI-evasion vector ("auto", "off", or a named
// vector from the internal dpi registry).
func (p *LocalProxy) SetDPIVector(name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dpiVectorName = dpi.Normalize(name)
}
