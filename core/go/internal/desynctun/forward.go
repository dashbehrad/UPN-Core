package desynctun

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// handleTCP is the gVisor TCP forwarder callback. The dial happens on its own
// goroutine so a slow destination cannot stall the packet pump.
func (r *Runner) handleTCP(req *tcp.ForwarderRequest) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.forwardTCP(req)
	}()
}

// forwardTCP connects to the original destination, accepts the client's
// connection on the stack and relays the bytes unchanged in both directions.
// The upstream connection is the Desync dialer's connection, whose first
// write intercepts the TLS ClientHello.
func (r *Runner) forwardTCP(req *tcp.ForwarderRequest) {
	host, port := endpointDest(req.ID())
	dst := joinHostPort(host, port)

	ctx, cancel := context.WithTimeout(r.ctx, tcpDialTimeout)
	upstream, err := r.dialTCP(ctx, "tcp", dst)
	cancel()
	if err != nil {
		r.logf("desynctun: tcp dial %s: %v", dst, err)
		// A RST tells the client the destination is unreachable, so it can try
		// another address right away.
		req.Complete(true)
		return
	}
	if r.ctx.Err() != nil {
		_ = upstream.Close()
		req.Complete(true)
		return
	}

	var wq waiter.Queue
	ep, tcpErr := req.CreateEndpoint(&wq)
	if tcpErr != nil {
		_ = upstream.Close()
		req.Complete(true)
		return
	}
	// The handshake with the client completes here; Complete(false) sends the
	// SYN/ACK.
	req.Complete(false)

	pair := &connPair{devConn: gonet.NewTCPConn(&wq, ep), upstream: upstream}
	if !r.track(pair) {
		pair.Close()
		return
	}
	defer func() {
		r.untrack(pair)
		pair.Close()
	}()
	r.relayTCP(pair)
}

// closeWriter is implemented by connections that can half-close their write
// side (*net.TCPConn, desync.Conn and gonet.TCPConn all do).
type closeWriter interface {
	CloseWrite() error
}

// relayTCP copies bytes in both directions until both directions have ended.
// A clean end of one direction half-closes the other connection so the peer
// sees EOF and can still send its remaining bytes; an error closes both.
func (r *Runner) relayTCP(pair *connPair) {
	var wg sync.WaitGroup
	wg.Add(2)

	copyDir := func(dst, src net.Conn, counter interface{ Add(uint64) uint64 }) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, rerr := src.Read(buf)
			if n > 0 {
				if _, werr := dst.Write(buf[:n]); werr != nil {
					pair.Close()
					return
				}
				counter.Add(uint64(n))
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					if cw, ok := dst.(closeWriter); ok {
						_ = cw.CloseWrite()
					} else {
						// No half-close: end both sides.
						pair.Close()
					}
				} else {
					pair.Close()
				}
				return
			}
		}
	}

	// client -> upstream (device to network)
	go copyDir(pair.upstream, pair.devConn, &r.txBytes)
	// upstream -> client (network to device)
	go copyDir(pair.devConn, pair.upstream, &r.rxBytes)

	wg.Wait()
}

// handleUDP is the gVisor UDP forwarder callback. It reports true: the flow is
// always handled here (either relayed or dropped), never answered by the stack
// with an ICMP port unreachable.
func (r *Runner) handleUDP(req *udp.ForwarderRequest) bool {
	var wq waiter.Queue
	ep, err := req.CreateEndpoint(&wq)
	if err != nil {
		return true
	}
	conn := gonet.NewUDPConn(&wq, ep)
	host, port := endpointDest(req.ID())
	dst := joinHostPort(host, port)

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.forwardUDP(conn, dst, port)
	}()
	return true
}

// forwardUDP reads the first datagram of a flow, drops QUIC flows to port 443
// and relays everything else to the destination.
func (r *Runner) forwardUDP(client *gonet.UDPConn, dst string, port int) {
	timeout := udpIdleTimeout

	// Closing the runner must release a flow that is waiting for datagrams.
	stop := context.AfterFunc(r.ctx, func() { _ = client.Close() })
	defer stop()

	buf := make([]byte, maxUDPDatagram)
	_ = client.SetReadDeadline(time.Now().Add(timeout))
	n, err := client.Read(buf)
	if err != nil {
		_ = client.Close()
		return
	}
	first := append([]byte(nil), buf[:n]...)

	if port == 443 && isQUICLongHeader(first) {
		// QUIC is not desynchronized here: the flow is dropped and the client
		// never gets an answer, so the browser falls back to TCP/TLS, which
		// the Desync dialer handles. The datagrams are read and discarded
		// (rather than closing the flow at once) so the client's
		// retransmissions stay on this flow instead of opening new ones.
		r.droppedQUIC.Add(1)
		r.logf("desynctun: dropping QUIC flow to %s", dst)
		r.discardUDP(client, buf, timeout)
		_ = client.Close()
		return
	}

	ctx, cancel := context.WithTimeout(r.ctx, udpDialTimeout)
	upstream, err := r.dialUDP(ctx, dst)
	cancel()
	if err != nil {
		r.logf("desynctun: udp dial %s: %v", dst, err)
		_ = client.Close()
		return
	}

	pair := &connPair{devConn: client, upstream: upstream}
	if !r.track(pair) {
		pair.Close()
		return
	}
	defer func() {
		r.untrack(pair)
		pair.Close()
	}()

	// The first datagram was already read to classify the flow.
	if _, err := upstream.Write(first); err != nil {
		return
	}
	r.txBytes.Add(uint64(len(first)))
	r.relayUDP(pair, timeout)
}

// isQUICLongHeader reports whether b starts with a QUIC long header: the two
// high bits of the first byte are set (QUIC v1 and v2 Initial, Handshake, 0-RTT
// and Retry packets all have the header form bit and the fixed bit set).
func isQUICLongHeader(b []byte) bool {
	return len(b) > 0 && b[0]&0xC0 == 0xC0
}

// discardUDP reads and throws away the datagrams of a dropped flow until the
// flow is closed, the runner stops or the flow is idle for timeout.
func (r *Runner) discardUDP(conn net.Conn, buf []byte, timeout time.Duration) {
	for {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		if _, err := conn.Read(buf); err != nil {
			return
		}
	}
}

// relayUDP forwards datagrams in both directions until either side fails, the
// flow is idle for timeout or the runner closes.
func (r *Runner) relayUDP(pair *connPair, timeout time.Duration) {
	var wg sync.WaitGroup
	wg.Add(2)

	relay := func(dst, src net.Conn, counter interface{ Add(uint64) uint64 }) {
		defer wg.Done()
		buf := make([]byte, maxUDPDatagram)
		for {
			_ = src.SetReadDeadline(time.Now().Add(timeout))
			n, err := src.Read(buf)
			if err != nil {
				pair.Close()
				return
			}
			if n == 0 {
				continue
			}
			if _, err := dst.Write(buf[:n]); err != nil {
				pair.Close()
				return
			}
			counter.Add(uint64(n))
		}
	}

	// client -> upstream
	go relay(pair.upstream, pair.devConn, &r.txBytes)
	// upstream -> client
	go relay(pair.devConn, pair.upstream, &r.rxBytes)

	wg.Wait()
}
