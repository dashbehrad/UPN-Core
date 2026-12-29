// Package anet is a minimal, standard-library-only stand-in for
// github.com/wlynxg/anet, wired in through a replace directive in
// core/go/go.mod.
//
// Why it exists: the latest upstream release (v0.0.5) enumerates interfaces on
// Android with netlink sockets and two //go:linkname references into
// net.zoneCache and golang.org/x/net/internal/socket.zoneCache. Go 1.23+
// rejects those references at link time ("link: github.com/wlynxg/anet:
// invalid reference to net.zoneCache"), which breaks gomobile bind and any
// GOOS=android link that reaches pion's stdnet package. The UPN Android client
// never depends on pion's interface enumeration: the mobile package pins a
// FixedNet (one interface, built from the VpnService's LinkProperties) through
// SettingEngine.SetNet, so stdnet's list is not used for candidate gathering.
// pion/ice still imports stdnet for its default net, so the symbol has to link.
//
// On every non-Android platform upstream anet is already a thin wrapper over
// the standard net package, so delegating to net here is behaviour-preserving
// there and simply drops the netlink/linkname code on Android.
package anet

import "net"

// Interfaces returns a list of the system's network interfaces.
func Interfaces() ([]net.Interface, error) { return net.Interfaces() }

// InterfaceAddrs returns a list of the system's unicast interface addresses.
func InterfaceAddrs() ([]net.Addr, error) { return net.InterfaceAddrs() }

// InterfaceAddrsByInterface returns the unicast addresses of ifi.
func InterfaceAddrsByInterface(ifi *net.Interface) ([]net.Addr, error) { return ifi.Addrs() }

// InterfaceByIndex returns the interface with the given index.
func InterfaceByIndex(index int) (*net.Interface, error) { return net.InterfaceByIndex(index) }

// InterfaceByName returns the interface with the given name.
func InterfaceByName(name string) (*net.Interface, error) { return net.InterfaceByName(name) }

// SetAndroidVersion is a no-op kept for API compatibility with upstream.
func SetAndroidVersion(version uint) {}
