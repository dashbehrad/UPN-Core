package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The api.ip.sb/geoip response shape: JSON with no success flag.
const geoipBody = `{"ip":"89.93.94.83","country":"France","isp":"Free SAS","asn":5410,"asn_organization":"Free SAS","latitude":48.85,"longitude":2.35,"continent_code":"EU","timezone":"Europe/Paris"}`

func TestEgressIPUsesOnlyApiIpSbGeoip(t *testing.T) {
	if egressIPURL != "https://api.ip.sb/geoip" {
		t.Fatalf("egress IP endpoint = %q, want https://api.ip.sb/geoip", egressIPURL)
	}
	for _, old := range []string{"ipify", "ipwho", "ipv8", "ifconfig.me", "icanhazip", "checkip.amazonaws.com"} {
		if strings.Contains(egressIPURL, old) {
			t.Fatalf("egress IP endpoint %q still names %s", egressIPURL, old)
		}
	}
}

func TestEgressIPParsesGeoipJSON(t *testing.T) {
	var gotAccept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAccept = r.Header.Get("Accept")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, geoipBody)
	}))
	defer srv.Close()

	ip, latency, err := egressIP(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("egressIP: %v", err)
	}
	if ip != "89.93.94.83" {
		t.Fatalf("egress IP = %q, want 89.93.94.83", ip)
	}
	if latency <= 0 {
		t.Fatalf("latency = %v, want a positive duration", latency)
	}
	if gotAccept != "application/json" {
		t.Fatalf("Accept header = %q, want application/json", gotAccept)
	}
}

func TestEgressIPRejectsUnusableResponses(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"http error", http.StatusServiceUnavailable, geoipBody, "HTTP 503"},
		{"html block page", http.StatusOK, "<html><body>blocked</body></html>", "unexpected egress response"},
		{"json without ip", http.StatusOK, `{"country":"France","asn":5410}`, "unexpected egress response"},
		{"ip is not an address", http.StatusOK, `{"ip":"not-an-ip"}`, "unexpected egress response"},
		{"empty body", http.StatusOK, "", "unexpected egress response"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			ip, _, err := egressIP(context.Background(), srv.Client(), srv.URL)
			if err == nil {
				t.Fatalf("egressIP returned %q, want an error", ip)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want it to contain %q", err.Error(), tc.want)
			}
			if ip != "" {
				t.Fatalf("ip = %q, want empty on error", ip)
			}
		})
	}
}

// TestEgressIPUsesHTTPSThroughLocalHTTPProxy checks the path EgressIP takes
// in production: an https:// request sent through the local HTTP proxy as a
// CONNECT tunnel, with the JSON body parsed after the TLS handshake.
func TestEgressIPUsesHTTPSThroughLocalHTTPProxy(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/geoip" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, geoipBody)
	}))
	defer target.Close()

	var connects int
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		connects++
		upstream, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = upstream.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		clientConn, _, err := hj.Hijack()
		if err != nil {
			_ = upstream.Close()
			return
		}
		_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(upstream, clientConn)
			_ = upstream.Close()
			close(done)
		}()
		_, _ = io.Copy(clientConn, upstream)
		_ = clientConn.Close()
		<-done
	}))
	defer proxy.Close()

	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(target.Certificate())
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}

	ip, _, err := egressIP(context.Background(), client, target.URL+"/geoip")
	if err != nil {
		t.Fatalf("egressIP through proxy: %v", err)
	}
	if ip != "89.93.94.83" {
		t.Fatalf("egress IP = %q, want 89.93.94.83", ip)
	}
	if connects != 1 {
		t.Fatalf("proxy saw %d CONNECT requests, want 1", connects)
	}
}
