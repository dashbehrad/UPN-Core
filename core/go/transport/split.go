package transport

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/upn-network/upn/core/go/internal/splittunnel"
)

type appContextKey struct{}

func appFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(appContextKey{}).(string); ok {
		return v
	}
	return ""
}

// SetSplit configures split tunneling: "all", "selected" or "smart".
func (p *LocalProxy) SetSplit(mode string, selected []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.splitMode = splittunnel.NormalizeMode(mode)
	p.splitSelected = splittunnel.NormalizeSelected(selected)
}

func (p *LocalProxy) splitConfig() (string, []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	mode := p.splitMode
	if mode == "" {
		mode = splittunnel.ModeAll
	}
	return mode, append([]string(nil), p.splitSelected...)
}

// shouldBypass decides whether target traffic must be dialed directly instead
// of through the UPN tunnel.
func (p *LocalProxy) shouldBypass(ctx context.Context, target string) bool {
	mode, selected := p.splitConfig()
	if mode == splittunnel.ModeAll {
		return false
	}
	app := appFromContext(ctx)
	if mode == splittunnel.ModeSelected {
		// Fail closed: when only selected apps should use the tunnel and the
		// originating app is unknown (or the list is empty), bypass instead of
		// tunneling traffic the user did not select.
		if len(selected) == 0 || app == "" {
			return true
		}
		return !splittunnel.AppSelected(app, selected)
	}
	// Smart tunneling: bypass .ir domains, Iranian IPs and Iranian apps.
	if app != "" && splittunnel.IsIranianApp(app) {
		return true
	}
	host := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if splittunnel.IsIranHost(host) {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return splittunnel.IsIranIP(ip)
	}
	resolveCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	addrs, err := net.DefaultResolver.LookupIPAddr(resolveCtx, host)
	cancel()
	if err == nil {
		for _, resolved := range addrs {
			if ip, ok := netip.AddrFromSlice(resolved.IP); ok && splittunnel.IsIranIP(ip) {
				return true
			}
		}
	}
	return false
}

func (p *LocalProxy) dialDirect(ctx context.Context, target string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, err
	}
	tuneConn(conn)
	return conn, nil
}
