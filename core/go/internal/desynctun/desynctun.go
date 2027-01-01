// Package desynctun is the user-space TCP/IP stack that sits between the OS
// TUN adapter and the Desync dialer of UPN 2.0's Desync mode.
//
// The OS routes IP packets into the TUN adapter; Runner reads them from a
// Device, feeds them into a gVisor netstack (gvisor.dev/gvisor, Apache-2.0)
// and terminates every TCP connection and UDP flow in user space:
//
//   - a TCP connection is dialed upstream with the injected TCP dial function
//     (in the controller: desync.Dialer.DialContext, so the first TLS
//     ClientHello of the connection is sent with the configured Desync
//     strategy) and the bytes are relayed unchanged in both directions;
//   - a UDP flow to port 443 that starts with a QUIC long header is dropped
//     without dialing anything, so browsers fall back to TCP/TLS, which the
//     Desync layer handles; every other UDP flow (DNS included) is relayed to
//     the destination with a plain UDP socket.
//
// The approach follows spoofdpi's TUN mode (xvzc/spoofdpi, Apache-2.0): a
// channel link endpoint, TCP and UDP forwarders and gonet connections. The
// code here is original Go written for UPN-Core.
package desynctun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/upn-network/upn/core/go/internal/desync"
)

// Tuning constants of the stack.
const (
	// defaultMTU is the adapter MTU used when Options.MTU is zero.
	defaultMTU = 1280
	// maxPacketSize bounds one IPv4 packet read from the device.
	maxPacketSize = 65535
	// channelQueueSize is the number of packets the gVisor link endpoint
	// queues in each direction.
	channelQueueSize = 256
	// nicID is the single NIC of the stack.
	nicID = tcpip.NICID(1)
	// tcpDialTimeout bounds one upstream TCP dial.
	tcpDialTimeout = 10 * time.Second
	// udpDialTimeout bounds one upstream UDP dial.
	udpDialTimeout = 10 * time.Second
	// maxUDPDatagram is the largest UDP payload read from a flow.
	maxUDPDatagram = 65535
	// shutdownTimeout bounds how long Close waits for the packet pumps, the
	// open flows and the stack to stop.
	shutdownTimeout = 3 * time.Second
)

// udpIdleTimeout is how long a UDP flow may be idle before it is closed, and
// how long a dropped QUIC flow keeps discarding datagrams. It is a variable
// only so tests can shorten it.
var udpIdleTimeout = 60 * time.Second

// Device is the packet source and sink: an OS TUN adapter. A *tunnel.Device
// from package tunnel satisfies it.
type Device interface {
	io.ReadWriteCloser
	// Name is the OS adapter name ("upn0", "UPN").
	Name() string
}

// Options configures a Runner.
type Options struct {
	// Device is the TUN adapter packets are read from and written to. Required.
	Device Device
	// MTU is the adapter MTU. Zero means 1280.
	MTU int
	// Config is the Desync configuration used by the default TCP dialer. The
	// zero value means desync.DefaultConfig().
	Config desync.Config
	// Dial opens an upstream TCP connection to address ("ip:port"), the
	// original destination the application dialed. Nil means a
	// desync.NewDialer(Config).DialContext.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// DialUDP opens the upstream UDP socket of a flow to address ("ip:port").
	// Nil means a plain net.Dialer dialing "udp".
	DialUDP func(ctx context.Context, address string) (net.Conn, error)
	// Logger receives diagnostic lines. Nil means log.Printf.
	Logger func(format string, args ...any)
}

// Stats is a snapshot of the Runner counters.
type Stats struct {
	// ActiveConns is the number of open TCP connections plus UDP flows.
	ActiveConns int
	// RxBytes is the payload received from the upstream side and written
	// back to the device (downstream).
	RxBytes uint64
	// TxBytes is the payload read from the device and sent upstream.
	TxBytes uint64
	// DroppedQUIC is the number of QUIC flows that were dropped.
	DroppedQUIC uint64
}

// Runner owns the network stack of one Desync session.
type Runner struct {
	dev  Device
	stk  *stack.Stack
	ep   *channel.Endpoint
	logf func(format string, args ...any)

	dialTCP func(ctx context.Context, network, address string) (net.Conn, error)
	dialUDP func(ctx context.Context, address string) (net.Conn, error)

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu    sync.Mutex
	conns map[*connPair]struct{}
	// closed is set by Close before it drains the conns, so a flow that is
	// being set up concurrently is closed instead of tracked.
	closed bool

	rxBytes     atomic.Uint64
	txBytes     atomic.Uint64
	droppedQUIC atomic.Uint64

	closeOnce sync.Once
	closeErr  error
}

// Start builds the network stack for opts and starts pumping packets between
// the device and the stack. The caller keeps ownership of the device's
// configuration (routes, DNS); Close closes it.
func Start(opts Options) (*Runner, error) {
	if opts.Device == nil {
		return nil, errors.New("desynctun: no device")
	}
	mtu := opts.MTU
	if mtu <= 0 {
		mtu = defaultMTU
	}
	cfg := opts.Config.Normalize()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("desynctun: invalid desync config: %w", err)
	}
	logf := opts.Logger
	if logf == nil {
		logf = log.Printf
	}
	dialTCP := opts.Dial
	if dialTCP == nil {
		dialTCP = desync.NewDialer(cfg).DialContext
	}
	dialUDP := opts.DialUDP
	if dialUDP == nil {
		var nd net.Dialer
		dialUDP = func(ctx context.Context, address string) (net.Conn, error) {
			return nd.DialContext(ctx, "udp", address)
		}
	}

	// The UPN TUN adapter carries IPv4 only, so the stack speaks IPv4 only.
	stk := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ep := channel.New(channelQueueSize, uint32(mtu), "")
	if err := stk.CreateNIC(nicID, ep); err != nil {
		stk.Destroy()
		return nil, fmt.Errorf("desynctun: create NIC: %v", err)
	}
	if err := stk.EnableNIC(nicID); err != nil {
		stk.Destroy()
		return nil, fmt.Errorf("desynctun: enable NIC: %v", err)
	}
	// Every packet read from the device is addressed to some remote
	// destination while the stack itself has no address of its own: the NIC
	// accepts everything (promiscuous) and answers for any address it is
	// asked for (spoofing).
	if err := stk.SetPromiscuousMode(nicID, true); err != nil {
		stk.Destroy()
		return nil, fmt.Errorf("desynctun: promiscuous mode: %v", err)
	}
	if err := stk.SetSpoofing(nicID, true); err != nil {
		stk.Destroy()
		return nil, fmt.Errorf("desynctun: spoofing mode: %v", err)
	}
	// 0.0.0.0/0 through the NIC, so replies to any destination leave through it.
	defaultSubnet, err := tcpip.NewSubnet(tcpip.AddrFrom4([4]byte{}), tcpip.MaskFrom("\x00\x00\x00\x00"))
	if err != nil {
		stk.Destroy()
		return nil, fmt.Errorf("desynctun: default subnet: %v", err)
	}
	stk.SetRouteTable([]tcpip.Route{{Destination: defaultSubnet, NIC: nicID}})

	ctx, cancel := context.WithCancel(context.Background())
	r := &Runner{
		dev:     opts.Device,
		stk:     stk,
		ep:      ep,
		logf:    logf,
		dialTCP: dialTCP,
		dialUDP: dialUDP,
		ctx:     ctx,
		cancel:  cancel,
		conns:   make(map[*connPair]struct{}),
	}

	// Terminate TCP connections and UDP flows in user space.
	tcpFwd := tcp.NewForwarder(stk, 0, 65535, r.handleTCP)
	stk.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	udpFwd := udp.NewForwarder(stk, r.handleUDP)
	stk.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	// Pump device -> stack and stack -> device.
	r.wg.Add(2)
	go r.readDevice()
	go r.writeDevice()
	return r, nil
}

// Close stops the packet pumps, closes every active connection and the device
// and destroys the stack. It is safe to call more than once and does not hang
// when a peer stopped answering.
func (r *Runner) Close() error {
	r.closeOnce.Do(func() {
		r.cancel()
		// Closing the device unblocks the read pump.
		r.closeErr = r.dev.Close()

		r.mu.Lock()
		r.closed = true
		open := make([]*connPair, 0, len(r.conns))
		for c := range r.conns {
			open = append(open, c)
		}
		r.mu.Unlock()
		for _, c := range open {
			_ = c.Close()
		}

		pumps := make(chan struct{})
		go func() {
			r.wg.Wait()
			close(pumps)
		}()
		select {
		case <-pumps:
		case <-time.After(shutdownTimeout):
			r.logf("desynctun: flows still running at shutdown")
		}

		// The gonet connections belong to the stack, so it goes last.
		destroyed := make(chan struct{})
		go func() {
			r.stk.Destroy()
			close(destroyed)
		}()
		select {
		case <-destroyed:
		case <-time.After(shutdownTimeout):
			r.logf("desynctun: network stack still stopping at shutdown")
		}
	})
	return r.closeErr
}

// Stats returns a snapshot of the Runner counters.
func (r *Runner) Stats() Stats {
	r.mu.Lock()
	active := len(r.conns)
	r.mu.Unlock()
	return Stats{
		ActiveConns: active,
		RxBytes:     r.rxBytes.Load(),
		TxBytes:     r.txBytes.Load(),
		DroppedQUIC: r.droppedQUIC.Load(),
	}
}

// track registers a flow so Close can close it. It reports false when the
// Runner is already closing; the caller then closes the flow itself.
func (r *Runner) track(c *connPair) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	r.conns[c] = struct{}{}
	return true
}

// untrack removes a flow from the active set.
func (r *Runner) untrack(c *connPair) {
	r.mu.Lock()
	delete(r.conns, c)
	r.mu.Unlock()
}

// readDevice moves packets from the TUN adapter into the stack. Only IPv4
// packets are accepted: the adapter is IPv4-only and anything else is dropped.
func (r *Runner) readDevice() {
	defer r.wg.Done()
	buf := make([]byte, maxPacketSize)
	for {
		n, err := r.dev.Read(buf)
		if err != nil {
			select {
			case <-r.ctx.Done():
				return
			default:
			}
			if errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed) || errors.Is(err, net.ErrClosed) {
				return
			}
			r.logf("desynctun: device read: %v", err)
			// Transient read error: do not spin.
			select {
			case <-r.ctx.Done():
				return
			case <-time.After(20 * time.Millisecond):
			}
			continue
		}
		if n <= 0 {
			continue
		}
		pkt := buf[:n]
		// Drop non-IPv4 packets (and anything too short to be an IPv4 header).
		if len(pkt) < 20 || pkt[0]>>4 != 4 {
			continue
		}
		// The stack takes ownership of the payload, so it gets its own copy of
		// the read buffer.
		data := buffer.MakeWithData(append([]byte(nil), pkt...))
		pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: data})
		r.ep.InjectInbound(ipv4.ProtocolNumber, pb)
		pb.DecRef()
	}
}

// writeDevice moves the packets the stack produced back to the TUN adapter.
func (r *Runner) writeDevice() {
	defer r.wg.Done()
	for {
		pkt := r.ep.ReadContext(r.ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		if b := view.AsSlice(); len(b) > 0 {
			if _, err := r.dev.Write(b); err != nil {
				view.Release()
				pkt.DecRef()
				select {
				case <-r.ctx.Done():
					return
				default:
				}
				if errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed) || errors.Is(err, net.ErrClosed) {
					return
				}
				r.logf("desynctun: device write: %v", err)
				continue
			}
		}
		view.Release()
		pkt.DecRef()
	}
}

// endpointAddress formats the IPv4 address of a transport endpoint ID as a
// dotted quad.
func endpointAddress(a tcpip.Address) string {
	return net.IP(a.AsSlice()).String()
}

// endpointDest is the original destination of a flow: the local address and
// port of the stack's transport endpoint ID.
func endpointDest(id stack.TransportEndpointID) (host string, port int) {
	return endpointAddress(id.LocalAddress), int(id.LocalPort)
}

// joinHostPort is net.JoinHostPort for an address and port pair.
func joinHostPort(host string, port int) string {
	return net.JoinHostPort(host, fmt.Sprintf("%d", port))
}

// connPair is one forwarded flow: the gVisor connection on the device side
// and the upstream connection on the network side. Closing it closes both, so
// a handler that is blocked on either side is released.
type connPair struct {
	devConn  net.Conn
	upstream net.Conn
	once     sync.Once
}

func (p *connPair) Close() error {
	p.once.Do(func() {
		_ = p.devConn.Close()
		if p.upstream != nil {
			_ = p.upstream.Close()
		}
	})
	return nil
}
