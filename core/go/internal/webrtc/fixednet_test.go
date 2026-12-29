package webrtc

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/transport/v5"
	"github.com/upn-network/upn/core/go/internal/transportiface"
)

func TestFixedNetExposesOnlyConfiguredInterface(t *testing.T) {
	fn, err := NewFixedNet("wlan0", 7, 1420, net.IPv4(192, 0, 2, 5))
	if err != nil {
		t.Fatalf("NewFixedNet: %v", err)
	}
	ifaces, err := fn.Interfaces()
	if err != nil {
		t.Fatalf("Interfaces: %v", err)
	}
	if len(ifaces) != 1 {
		t.Fatalf("Interfaces() = %d interfaces, want 1 (the OS list must never be read)", len(ifaces))
	}
	ifc := ifaces[0]
	if ifc.Name != "wlan0" || ifc.Index != 7 || ifc.MTU != 1420 {
		t.Fatalf("interface = %+v", ifc.Interface)
	}
	if ifc.Flags&net.FlagUp == 0 {
		t.Fatalf("flags = %v, want FlagUp", ifc.Flags)
	}
	if ifc.Flags&net.FlagLoopback != 0 {
		t.Fatalf("a non-loopback address must not mark the interface loopback")
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		t.Fatalf("Addrs: %v", err)
	}
	if len(addrs) != 1 || addrs[0].String() != "192.0.2.5/32" {
		t.Fatalf("addrs = %v, want [192.0.2.5/32]", addrs)
	}
	if got, err := fn.InterfaceByIndex(7); err != nil || got.Name != "wlan0" {
		t.Fatalf("InterfaceByIndex(7) = %v, %v", got, err)
	}
	if got, err := fn.InterfaceByName("wlan0"); err != nil || got.Index != 7 {
		t.Fatalf("InterfaceByName(wlan0) = %v, %v", got, err)
	}
	if _, err := fn.InterfaceByName("lo"); !errors.Is(err, transport.ErrInterfaceNotFound) {
		t.Fatalf("InterfaceByName(lo) err = %v, want ErrInterfaceNotFound", err)
	}
	if _, err := fn.InterfaceByIndex(1); err == nil {
		t.Fatal("InterfaceByIndex(1) must not resolve on a fixed net")
	}
	// The embedded stdnet.Net still provides the socket methods.
	c, err := fn.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("FixedNet.ListenUDP: %v", err)
	}
	_ = c.Close()
}

func TestFixedNetRejectsBadInput(t *testing.T) {
	if _, err := NewFixedNet("", 1, 1500, net.IPv4(192, 0, 2, 1)); err == nil {
		t.Fatal("empty name must be rejected")
	}
	if _, err := NewFixedNet("wlan0", 1, 1500, net.ParseIP("2001:db8::1")); err == nil {
		t.Fatal("IPv6 address must be rejected (IPv4 only)")
	}
	if _, err := NewFixedNet("wlan0", 1, 1500, nil); err == nil {
		t.Fatal("nil address must be rejected")
	}
}

func TestFixedNetLoopbackFlag(t *testing.T) {
	fn, err := NewFixedNet("lo", 1, 65536, net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatalf("NewFixedNet: %v", err)
	}
	ifaces, _ := fn.Interfaces()
	if ifaces[0].Flags&net.FlagLoopback == 0 {
		t.Fatalf("loopback address must set FlagLoopback, flags = %v", ifaces[0].Flags)
	}
}

// TestUDPMuxListenAddressesUseFixedNet: with a UDPMux on an unspecified socket
// pion asks the transport.Net for the interface list to find its listen
// addresses. With a FixedNet the answer comes from the fixed interface (no
// netlink, no OS enumeration); with the socket bound to a concrete address
// the mux reports that address directly.
func TestUDPMuxListenAddressesUseFixedNet(t *testing.T) {
	fn, err := NewFixedNet("wlan0", 7, 1500, net.IPv4(192, 0, 2, 5))
	if err != nil {
		t.Fatal(err)
	}
	wild, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		t.Fatal(err)
	}
	muxWild := ice.NewUDPMuxDefault(ice.UDPMuxParams{UDPConn: wild, Net: fn})
	defer func() { _ = muxWild.Close() }()
	addrs := muxWild.GetListenAddresses()
	if len(addrs) != 1 {
		t.Fatalf("unspecified socket + FixedNet: listen addresses = %v, want [192.0.2.5:port]", addrs)
	}
	ua, ok := addrs[0].(*net.UDPAddr)
	if !ok || !ua.IP.Equal(net.IPv4(192, 0, 2, 5)) {
		t.Fatalf("listen address = %v, want 192.0.2.5", addrs[0])
	}

	bound, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	muxBound := ice.NewUDPMuxDefault(ice.UDPMuxParams{UDPConn: bound, Net: fn})
	defer func() { _ = muxBound.Close() }()
	addrs = muxBound.GetListenAddresses()
	if len(addrs) != 1 {
		t.Fatalf("bound socket: listen addresses = %v", addrs)
	}
	if ua, ok := addrs[0].(*net.UDPAddr); !ok || !ua.IP.Equal(net.IPv4(127, 0, 0, 1)) || ua.Port != bound.LocalAddr().(*net.UDPAddr).Port {
		t.Fatalf("bound socket listen address = %v, want %v", addrs[0], bound.LocalAddr())
	}
}

// TestDialWithLocalIPFixedNetAndProtectFD is the Android client path: the
// outer UDP socket is bound to the pinned local IPv4 address, pion gets a
// FixedNet instead of the OS interface list, and ProtectFD sees the socket's
// file descriptor before any packet is sent.
func TestDialWithLocalIPFixedNetAndProtectFD(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	l := startListener(t, reg, nil)

	fn, err := NewFixedNet("lo", 1, 1500, net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var fds []int
	sess, err := dialClient(t, l, "alice", testToken, func(c *DialConfig) {
		c.LocalIP = net.IPv4(127, 0, 0, 1)
		c.Net = fn
		c.ProtectFD = func(fd int) error {
			mu.Lock()
			fds = append(fds, fd)
			mu.Unlock()
			return nil
		}
	})
	if err != nil {
		t.Fatalf("Dial with LocalIP/FixedNet/ProtectFD: %v", err)
	}
	defer sess.Close()
	if sess.Auth.VPNIP == "" {
		t.Fatal("no VPN IP assigned")
	}
	mu.Lock()
	gotFDs := append([]int(nil), fds...)
	mu.Unlock()
	if len(gotFDs) != 1 || gotFDs[0] < 0 {
		t.Fatalf("ProtectFD calls = %v, want one valid fd (the outer UDP socket is the only socket)", gotFDs)
	}
	la := sess.mux.GetListenAddresses()
	if len(la) != 1 {
		t.Fatalf("client mux listen addresses = %v", la)
	}
	if ua, ok := la[0].(*net.UDPAddr); !ok || !ua.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("client mux bound to %v, want 127.0.0.1", la[0])
	}
	// The offer carries only the pinned address, never a 0.0.0.0 or a
	// second interface's candidate.
	ld := sess.pc.LocalDescription()
	if ld == nil {
		t.Fatal("no local description")
	}
	candidates := 0
	for _, line := range strings.Split(ld.SDP, "\n") {
		if !strings.HasPrefix(line, "a=candidate:") {
			continue
		}
		candidates++
		if !strings.Contains(line, " 127.0.0.1 ") {
			t.Fatalf("candidate is not the pinned address: %q", line)
		}
		if strings.Contains(line, "0.0.0.0") {
			t.Fatalf("candidate uses 0.0.0.0: %q", line)
		}
	}
	if candidates == 0 {
		t.Fatalf("offer SDP has no candidate:\n%s", ld.SDP)
	}
}

func TestDialRejectsNonIPv4LocalIP(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	l := startListener(t, reg, nil)
	_, err := dialClient(t, l, "alice", testToken, func(c *DialConfig) {
		c.LocalIP = net.ParseIP("2001:db8::1")
	})
	if err == nil || !strings.Contains(err.Error(), "not an IPv4 address") {
		t.Fatalf("Dial with IPv6 LocalIP err = %v", err)
	}
}

// TestDialProtectFDErrorAbortsBeforeAnyPacket: when the platform refuses to
// protect the socket the dial fails immediately and the server never sees a
// STUN request (no session is created).
func TestDialProtectFDErrorAbortsBeforeAnyPacket(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	l := startListener(t, reg, nil)
	want := errors.New("protect refused")
	_, err := dialClient(t, l, "alice", testToken, func(c *DialConfig) {
		c.LocalIP = net.IPv4(127, 0, 0, 1)
		c.ProtectFD = func(int) error { return want }
	})
	if !errors.Is(err, want) {
		t.Fatalf("Dial err = %v, want %v", err, want)
	}
	time.Sleep(100 * time.Millisecond)
	if s := l.Sessions(); len(s) != 0 {
		t.Fatalf("server created %d session(s) although the socket was never protected", len(s))
	}
	if n := l.UnknownUfrags(); n != 0 {
		t.Fatalf("server saw %d packet(s) from an unprotected socket", n)
	}
}

// TestTransportCarriesLocalInterfaceAndProtectFD checks the
// transportiface.SessionConfig path the mobile package uses.
func TestTransportCarriesLocalInterfaceAndProtectFD(t *testing.T) {
	reg := newRegistry(t, map[string]string{"alice": testToken})
	l := startListener(t, reg, nil)
	ep := l.Endpoint()
	tr := &Transport{Dial: DialConfig{
		IncludeLoopback: true,
		Timeouts:        Timeouts{Keepalive: time.Second, Disconnected: 2 * time.Second, Failed: 3 * time.Second},
	}}
	protected := 0
	cfg := transportiface.SessionConfig{
		Endpoints: []transportiface.Endpoint{{Address: ep.Addr, Port: ep.Port, Fingerprint: ep.Fingerprint}},
		ClientID:  "alice",
		AuthToken: testToken,
		MTU:       1100,
		ProtectFD: func(fd int) error { protected++; return nil },
		LocalInterface: &transportiface.LocalInterface{
			Name: "lo", Index: 1, MTU: 1500, IPv4: "127.0.0.1",
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	sess, err := tr.Connect(ctx, cfg)
	if err != nil {
		t.Fatalf("Transport.Connect with LocalInterface: %v", err)
	}
	defer func() { _ = sess.Close() }()
	if protected != 1 {
		t.Fatalf("ProtectFD called %d times, want 1", protected)
	}
	if info := sess.Info(); info.VPNIP == "" {
		t.Fatalf("session info = %+v", info)
	}
	// An invalid address is rejected before any socket is opened.
	cfg.LocalInterface = &transportiface.LocalInterface{Name: "wlan0", Index: 2, MTU: 1500, IPv4: "not-an-ip"}
	if _, err := tr.Connect(ctx, cfg); err == nil || !strings.Contains(err.Error(), "invalid IPv4 address") {
		t.Fatalf("Connect with invalid LocalInterface.IPv4 err = %v", err)
	}
	cfg.LocalInterface = &transportiface.LocalInterface{Name: "", Index: 2, MTU: 1500, IPv4: "127.0.0.1"}
	if _, err := tr.Connect(ctx, cfg); err == nil || !strings.Contains(err.Error(), "interface name") {
		t.Fatalf("Connect with empty LocalInterface.Name err = %v", err)
	}
}
