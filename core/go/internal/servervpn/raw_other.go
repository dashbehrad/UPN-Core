//go:build !linux

package servervpn

import (
	"bufio"
	"errors"
	"net"

	"github.com/upn-network/upn/core/go/internal/netpolicy"
)

type Config struct {
	Interface         string
	Subnet            string
	MTU               int
	DNS               string
	DNSUpstreams      []string
	DisableDNSService bool
	Policy            netpolicy.Policy
}

// RawServer is only implemented on Linux servers.
type RawServer struct {
	stats rawStats
}

var errUnsupported = errors.New("UPN2 raw IP tunnel is supported on Linux servers only")

func New(Config) (*RawServer, error) {
	return nil, errUnsupported
}

func (*RawServer) Reserve() ([4]byte, error) { return [4]byte{}, errUnsupported }

func (*RawServer) Release([4]byte) {}

func (*RawServer) Handle(net.Conn, *bufio.Reader, [4]byte) {}

func (*RawServer) AttachClient([4]byte, func([]byte)) func() {
	return func() {}
}

func (*RawServer) AttachClientKeepLease([4]byte, func([]byte)) func() {
	return func() {}
}

func (*RawServer) InjectClientPacket([4]byte, []byte) {}

func (*RawServer) Info() (int, string)  { return 0, "" }
func (*RawServer) Hardening() Hardening { return Hardening{} }

func (*RawServer) Close() error { return nil }

func FormatIPv4(b [4]byte) string {
	return net.IPv4(b[0], b[1], b[2], b[3]).String()
}
