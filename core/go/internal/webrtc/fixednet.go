package webrtc

import (
	"errors"
	"fmt"
	"net"

	"github.com/pion/transport/v5"
	"github.com/pion/transport/v5/stdnet"
)

// FixedNet is a transport.Net whose interface list is fixed at construction
// instead of being read from the OS.
//
// pion's ICE agent enumerates the host's interfaces (net.Interfaces, i.e.
// netlink on Linux) to build host candidates. Android 11+ denies netlink to
// apps (SELinux), so the enumeration fails there and pion ends up with no
// candidates at all. On Android the app knows the active network's interface
// from ConnectivityManager; the mobile package hands it to the transport,
// which wraps it in a FixedNet and passes it to pion through
// SettingEngine.SetNet and ice.UDPMuxParams.Net. Every other method
// (ListenUDP, DialUDP, ...) is delegated to the standard library through the
// embedded stdnet.Net, which is created empty and never touches netlink.
type FixedNet struct {
	*stdnet.Net
	ifaces []*transport.Interface
}

// NewFixedNet returns a FixedNet that exposes exactly one interface: name,
// index, mtu and the given IPv4 address. A loopback address marks the
// interface with net.FlagLoopback (tests only).
func NewFixedNet(name string, index, mtu int, ip net.IP) (*FixedNet, error) {
	v4 := ip.To4()
	if v4 == nil {
		return nil, fmt.Errorf("webrtc: fixed net needs an IPv4 address, got %v", ip)
	}
	if name == "" {
		return nil, errors.New("webrtc: fixed net needs an interface name")
	}
	if mtu <= 0 {
		mtu = 1500
	}
	flags := net.FlagUp | net.FlagRunning
	if v4.IsLoopback() {
		flags |= net.FlagLoopback
	}
	ifc := transport.NewInterface(net.Interface{
		Index: index,
		Name:  name,
		MTU:   mtu,
		Flags: flags,
	})
	ifc.AddAddress(&net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)})
	return &FixedNet{
		Net:    &stdnet.Net{},
		ifaces: []*transport.Interface{ifc},
	}, nil
}

// Interfaces returns the fixed interface list (never the OS list).
func (n *FixedNet) Interfaces() ([]*transport.Interface, error) {
	return n.ifaces, nil
}

// InterfaceByIndex returns the fixed interface when the index matches.
func (n *FixedNet) InterfaceByIndex(index int) (*transport.Interface, error) {
	for _, ifc := range n.ifaces {
		if ifc.Index == index {
			return ifc, nil
		}
	}
	return nil, fmt.Errorf("%w: index=%d", transport.ErrInterfaceNotFound, index)
}

// InterfaceByName returns the fixed interface when the name matches.
func (n *FixedNet) InterfaceByName(name string) (*transport.Interface, error) {
	for _, ifc := range n.ifaces {
		if ifc.Name == name {
			return ifc, nil
		}
	}
	return nil, fmt.Errorf("%w: %s", transport.ErrInterfaceNotFound, name)
}

var _ transport.Net = (*FixedNet)(nil)
