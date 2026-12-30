package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// egressIPURL is the public-IP service the desktop diagnostic asks which
// address it sees. It answers with JSON such as
// {"ip":"89.93.94.83","country":"France","isp":"...","asn":5410,...} and has
// no success flag; only the "ip" field is used.
const egressIPURL = "https://api.ip.sb/geoip"

// egressIPResponse is the part of the api.ip.sb/geoip response EgressIP reads.
type egressIPResponse struct {
	IP string `json:"ip"`
}

// EgressIP fetches the public egress IP through the local HTTP proxy and
// reports the round-trip latency. The lookup goes to https://api.ip.sb/geoip
// over the proxy's CONNECT tunnel and is parsed as JSON.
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
	return egressIP(ctx, client, egressIPURL)
}

// egressIP performs the lookup against endpoint with client and parses the
// JSON reply. It is separate from EgressIP so tests can point it at a local
// server.
func egressIP(ctx context.Context, client *http.Client, endpoint string) (string, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Accept", "application/json")
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("egress IP lookup: HTTP %d", resp.StatusCode)
	}
	var parsed egressIPResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", 0, fmt.Errorf("unexpected egress response %q", snippet(body))
	}
	ip := strings.TrimSpace(parsed.IP)
	if net.ParseIP(ip) == nil {
		return "", 0, fmt.Errorf("unexpected egress response %q", ip)
	}
	return ip, time.Since(start), nil
}

// snippet returns at most 64 characters of body for an error message.
func snippet(body []byte) string {
	s := strings.TrimSpace(string(body))
	if len(s) > 64 {
		s = s[:64] + "..."
	}
	return s
}
