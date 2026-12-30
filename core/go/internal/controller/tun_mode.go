package controller

import (
	"fmt"
	"log"
	"strings"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/transportiface"
	"github.com/upn-network/upn/core/go/tunnel"
)

// SetTUNDefaultRoute controls whether TUN mode installs catch-all routes
// (0.0.0.0/0 on Linux, 0.0.0.0/1 + 128.0.0.0/1 on Windows). Default true.
// The lab tests set it to false so the client TUN adapter does not steal the
// sandbox's default route.
func (c *Controller) SetTUNDefaultRoute(v bool) {
	c.tun.SetDefaultRoute(v)
}

// stopTunPump detaches and closes the TUN pump, if any. The adapter itself is
// closed by c.tun.Deactivate().
func (c *Controller) stopTunPump() {
	c.mu.Lock()
	p := c.tunPump
	c.tunPump = nil
	c.mu.Unlock()
	if p != nil {
		p.Close()
	}
}

// tunLeaseCIDR is the address/prefix put on the TUN adapter for a session:
// the server's lease (x.y.z.n) with the prefix of the profile's tunnel
// subnet. Empty when the session reported no lease.
func (c *Controller) tunLeaseCIDR(p config.CanonicalProfile, info transportiface.SessionInfo) string {
	vpnIP := strings.TrimSpace(info.VPNIP)
	if vpnIP == "" {
		return ""
	}
	prefix := 24
	if _, ones, err := tunnel.ParseIPv4CIDR(p.VPNAddresses.IPv4CIDR); err == nil {
		prefix = ones
	}
	return fmt.Sprintf("%s/%d", vpnIP, prefix)
}

// activateTUN brings up the OS TUN adapter for a WebRTC session and returns
// the pump that will connect it to the session's tun channel. It does not
// attach a session yet (the caller does that once the state is published).
func (c *Controller) activateTUN(p config.CanonicalProfile, info transportiface.SessionInfo) (*tunPump, error) {
	lease := c.tunLeaseCIDR(p, info)
	if lease == "" {
		return nil, tunnel.ErrNoLease
	}
	gateway := strings.TrimSpace(info.Gateway)
	if gateway == "" {
		gateway = tunnel.GatewayFor(lease)
	}
	var dns []string
	if d := strings.TrimSpace(info.DNS); d != "" {
		dns = append(dns, d)
	} else if gateway != "" {
		dns = append(dns, gateway)
	}
	// The server endpoints get host routes via the physical uplink so the
	// WebRTC UDP traffic itself never enters the tunnel it carries.
	var bypass []string
	if p.WebRTC != nil {
		for _, ep := range p.WebRTC.Endpoints {
			if ep.Address != "" {
				bypass = append(bypass, ep.Address)
			}
		}
	}
	cfg := tunnel.Config{
		IPv4CIDR: lease,
		// The client adapter is IPv4-only: no IPv6 address or route is
		// configured on the TUN adapter, and IPv6 is blocked while the tunnel
		// is connected (unreachable routes on Linux, a firewall rule and a
		// disabled IPv6 binding on Windows, allowFamily(AF_INET) only on
		// Android). The adapter MTU is 1280 (the IPv6 minimum link MTU), so
		// the kernel would otherwise auto-configure IPv6 link-local state on
		// it; Linux also writes disable_ipv6=1 on the adapter.
		IPv6CIDR:     "",
		MTU:          p.MTU,
		Gateway:      gateway,
		DNS:          dns,
		DefaultRoute: c.tun.DefaultRoute(),
		BypassIPs:    bypass,
	}
	dev, err := c.tun.Activate(cfg)
	if err != nil {
		return nil, err
	}
	return newTunPump(dev), nil
}

// reconfigureTUNLease moves the TUN adapter to the new session's lease when a
// reconnect resumed the session on a different address.
func (c *Controller) reconfigureTUNLease(pump *tunPump, p config.CanonicalProfile, info transportiface.SessionInfo) error {
	if pump == nil {
		return nil
	}
	lease := c.tunLeaseCIDR(p, info)
	if lease == "" {
		return nil
	}
	c.mu.RLock()
	cur := c.vpnIP
	c.mu.RUnlock()
	if cur == strings.TrimSpace(info.VPNIP) {
		return nil
	}
	if err := pump.dev.Reconfigure(lease); err != nil {
		return err
	}
	c.mu.Lock()
	c.vpnIP = strings.TrimSpace(info.VPNIP)
	c.mu.Unlock()
	return nil
}

// refreshTUNBypass moves the server endpoint host routes onto the host's
// current IPv4 default route. The controller calls it before every reconnect
// dial: after a network change the old bypass routes point at the previous
// gateway and the new session's UDP could not reach the server (M16).
func (c *Controller) refreshTUNBypass(pump *tunPump, p config.CanonicalProfile) {
	if pump == nil || pump.dev == nil || p.WebRTC == nil {
		return
	}
	ref, ok := pump.dev.(tunnel.BypassRefresher)
	if !ok {
		return
	}
	var ips []string
	for _, ep := range p.WebRTC.Endpoints {
		if ep.Address != "" {
			ips = append(ips, ep.Address)
		}
	}
	if len(ips) == 0 {
		return
	}
	if err := ref.RefreshBypass(ips); err != nil {
		log.Printf("upn: webrtc reconnect: refreshing server bypass routes failed: %v", err)
	}
}
