package transport

import (
	"bufio"
	"io"
	"net"
)

// The OOB-injection DPI evasion technique sends a single TCP urgent byte
// (MSG_OOB) between fragments of the first TLS ClientHello so DPI devices that
// inspect SNI see a broken/desynchronised record, while the server's TCP stack
// discards the urgent byte and receives an intact stream.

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

// copyClientToUpstream relays the local client stream to the tunnel and
// applies OOB injection to the first TLS ClientHello flight.
func (p *LocalProxy) copyClientToUpstream(upstream net.Conn, br *bufio.Reader) {
	buf := make([]byte, 32*1024)
	n := readFirstFlight(br, buf)
	if n > 0 {
		first := buf[:n]
		p.txBytes.Add(uint64(n))
		cut := tlsClientHelloSplit(first)
		if cut > 0 && cut < len(first) {
			if _, err := upstream.Write(first[:cut]); err != nil {
				return
			}
			_ = sendOOB(upstream, byte('A'+n%26))
			if _, err := upstream.Write(first[cut:]); err != nil {
				return
			}
		} else if _, err := upstream.Write(first); err != nil {
			return
		}
	}
	_, _ = io.Copy(&countingWriter{w: upstream, counter: &p.txBytes}, br)
}

// tlsClientHelloSplit returns the offset (within pkt) at which to split the
// first TLS ClientHello flight, preferring the middle of the SNI host name.
// It returns -1 when pkt is not a TLS ClientHello.
func tlsClientHelloSplit(pkt []byte) int {
	if len(pkt) < 5 || pkt[0] != 0x16 || pkt[1] != 0x03 {
		return -1
	}
	recordLen := int(pkt[3])<<8 | int(pkt[4])
	recEnd := 5 + recordLen
	if recEnd > len(pkt) {
		recEnd = len(pkt)
	}
	pos := 5
	if pos+4 > recEnd || pkt[pos] != 0x01 {
		return -1
	}
	hsLen := int(pkt[pos+1])<<16 | int(pkt[pos+2])<<8 | int(pkt[pos+3])
	hsEnd := pos + 4 + hsLen
	if hsEnd > recEnd {
		hsEnd = recEnd
	}
	p := pos + 4 + 34 // client_version + random
	if p >= hsEnd {
		return -1
	}
	sidLen := int(pkt[p])
	p += 1 + sidLen
	if p+2 > hsEnd {
		return -1
	}
	csLen := int(pkt[p])<<8 | int(pkt[p+1])
	p += 2 + csLen
	if p+1 > hsEnd {
		return -1
	}
	compLen := int(pkt[p])
	p += 1 + compLen
	if p+2 > hsEnd {
		return -1
	}
	extTotal := int(pkt[p])<<8 | int(pkt[p+1])
	p += 2
	extEnd := p + extTotal
	if extEnd > hsEnd {
		extEnd = hsEnd
	}
	for p+4 <= extEnd {
		extType := int(pkt[p])<<8 | int(pkt[p+1])
		extLen := int(pkt[p+2])<<8 | int(pkt[p+3])
		eStart := p + 4
		eEnd := eStart + extLen
		if eEnd > extEnd {
			break
		}
		if extType == 0 && eStart+5 <= eEnd { // server_name
			nameLen := int(pkt[eStart+3])<<8 | int(pkt[eStart+4])
			hostStart := eStart + 5
			hostEnd := hostStart + nameLen
			if hostEnd > eEnd {
				hostEnd = eEnd
			}
			if hostEnd > hostStart {
				return hostStart + (hostEnd-hostStart)/2
			}
		}
		p = eEnd
	}
	mid := 5 + (recEnd-5)/2
	if mid > 5 && mid < recEnd {
		return mid
	}
	return -1
}
