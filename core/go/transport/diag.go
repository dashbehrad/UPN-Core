package transport

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// EgressIP fetches the public egress IP through the local HTTP proxy and
// reports the round-trip latency.
func EgressIP(ctx context.Context, proxyAddr string) (string, time.Duration, error) {
	proxyURL, err := url.Parse("http://" + proxyAddr)
	if err != nil {
		return "", 0, err
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			DisableKeepAlives: true,
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://api.ipify.org", nil)
	if err != nil {
		return "", 0, err
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		return "", 0, err
	}
	ip := strings.TrimSpace(string(body))
	if net.ParseIP(ip) == nil {
		return "", 0, fmt.Errorf("unexpected egress response %q", ip)
	}
	return ip, time.Since(start), nil
}
