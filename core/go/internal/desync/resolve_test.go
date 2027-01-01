package desync

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// startFakeDNS serves one A record (answerIP) for any A query on a local UDP
// socket and returns its host:port address. Queries for names starting with
// "nx" get NXDOMAIN.
func startFakeDNS(t *testing.T, answerIP [4]byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake dns: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var req dnsmessage.Message
			if err := req.Unpack(buf[:n]); err != nil || len(req.Questions) == 0 {
				continue
			}
			q := req.Questions[0]
			resp := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID:                 req.ID,
					Response:           true,
					RecursionDesired:   true,
					RecursionAvailable: true,
				},
				Questions: req.Questions,
			}
			if strings.HasPrefix(strings.ToLower(q.Name.String()), "nx") {
				resp.Header.RCode = dnsmessage.RCodeNameError
			} else if q.Type == dnsmessage.TypeA {
				resp.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{
						Name:  q.Name,
						Type:  dnsmessage.TypeA,
						Class: dnsmessage.ClassINET,
						TTL:   60,
					},
					Body: &dnsmessage.AResource{A: answerIP},
				}}
			}
			out, err := resp.Pack()
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(out, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestResolveHostLiteral(t *testing.T) {
	addr, err := ResolveHost(context.Background(), "192.0.2.1", " 203.0.113.7 ")
	if err != nil {
		t.Fatalf("ResolveHost(literal) = %v", err)
	}
	if addr != netip.MustParseAddr("203.0.113.7") {
		t.Fatalf("ResolveHost(literal) = %v, want 203.0.113.7", addr)
	}
	if _, err := ResolveHost(context.Background(), "192.0.2.1", "2001:db8::1"); err == nil {
		t.Fatal("ResolveHost(IPv6 literal) succeeded, want an error")
	}
	if _, err := ResolveHost(context.Background(), "192.0.2.1", ""); err == nil {
		t.Fatal("ResolveHost(empty) succeeded, want an error")
	}
	if _, err := ResolveHost(context.Background(), "192.0.2.1", "bad host"); err == nil {
		t.Fatal("ResolveHost(space in name) succeeded, want an error")
	}
}

func TestQueryA(t *testing.T) {
	srv := startFakeDNS(t, [4]byte{93, 184, 216, 34})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addr, err := queryA(ctx, srv, "example.com")
	if err != nil {
		t.Fatalf("queryA = %v", err)
	}
	if addr != netip.MustParseAddr("93.184.216.34") {
		t.Fatalf("queryA = %v, want 93.184.216.34", addr)
	}
	if _, err := queryA(ctx, srv, "nx.example.com"); err == nil {
		t.Fatal("queryA(NXDOMAIN) succeeded, want an error")
	} else if !strings.Contains(err.Error(), "RCodeNameError") {
		t.Fatalf("queryA(NXDOMAIN) error = %v, want RCodeNameError", err)
	}
}

func TestResolveHostRejectsBadServer(t *testing.T) {
	if _, err := ResolveHost(context.Background(), "not-an-ip", "example.com"); err == nil {
		t.Fatal("ResolveHost with an invalid DNS server succeeded, want an error")
	}
}
