package webrtc

import (
	"context"
	"net"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func buildReviewDNSQuery(t *testing.T, id uint16, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	n, err := dnsmessage.NewName(name + ".")
	if err != nil {
		t.Fatalf("NewName(%q): %v", name, err)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		t.Fatalf("StartQuestions: %v", err)
	}
	if err := b.Question(dnsmessage.Question{Name: n, Type: typ, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatalf("Question: %v", err)
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	return msg
}

func buildReviewDNSReply(t *testing.T, id uint16, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	n, err := dnsmessage.NewName(name + ".")
	if err != nil {
		t.Fatalf("NewName(%q): %v", name, err)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: true, RecursionDesired: true, RecursionAvailable: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		t.Fatalf("StartQuestions: %v", err)
	}
	if err := b.Question(dnsmessage.Question{Name: n, Type: typ, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatalf("Question: %v", err)
	}
	if err := b.StartAnswers(); err != nil {
		t.Fatalf("StartAnswers: %v", err)
	}
	if err := b.AResource(dnsmessage.ResourceHeader{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}}); err != nil {
		t.Fatalf("AResource: %v", err)
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	return msg
}

// TestDNSResponseMatches: a reply is accepted only when the ID, QR bit and
// question (name case-insensitively, type, class) match the query
// (review L4).
func TestDNSResponseMatches(t *testing.T) {
	query := buildReviewDNSQuery(t, 0x4242, "www.example.com", dnsmessage.TypeA)
	good := buildReviewDNSReply(t, 0x4242, "www.example.com", dnsmessage.TypeA)
	if !dnsResponseMatches(query, good) {
		t.Fatal("matching reply rejected")
	}
	if dnsResponseMatches(query, buildReviewDNSReply(t, 0x4242, "other.example.com", dnsmessage.TypeA)) {
		t.Fatal("reply for another name accepted")
	}
	if dnsResponseMatches(query, buildReviewDNSReply(t, 0x4242, "www.example.com", dnsmessage.TypeAAAA)) {
		t.Fatal("reply for another qtype accepted")
	}
	if dnsResponseMatches(query, buildReviewDNSReply(t, 0x9999, "www.example.com", dnsmessage.TypeA)) {
		t.Fatal("reply with another ID accepted")
	}
	// Case-insensitive name comparison: the reply echoes WWW.EXAMPLE.COM.
	if !dnsResponseMatches(query, buildReviewDNSReply(t, 0x4242, "WWW.Example.COM", dnsmessage.TypeA)) {
		t.Fatal("reply with a differently-cased question name rejected")
	}
	// A query (QR clear) is not a reply.
	if dnsResponseMatches(query, buildReviewDNSQuery(t, 0x4242, "www.example.com", dnsmessage.TypeA)) {
		t.Fatal("datagram without QR accepted as a reply")
	}
}

// TestExchangeUDPIgnoresStrayReplies: stray datagrams (wrong question, wrong
// ID) that arrive before the real answer are skipped and the real answer is
// returned (review L4).
func TestExchangeUDPIgnoresStrayReplies(t *testing.T) {
	query := buildReviewDNSQuery(t, 0x5151, "real.example.com", dnsmessage.TypeA)
	strayQuestion := buildReviewDNSReply(t, 0x5151, "spoof.example.com", dnsmessage.TypeA)
	strayID := buildReviewDNSReply(t, 0x1111, "real.example.com", dnsmessage.TypeA)
	good := buildReviewDNSReply(t, 0x5151, "real.example.com", dnsmessage.TypeA)

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 4096)
		_, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		_, _ = pc.WriteTo(strayQuestion, addr)
		_, _ = pc.WriteTo(strayID, addr)
		time.Sleep(20 * time.Millisecond)
		_, _ = pc.WriteTo(good, addr)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got, err := exchangeUDP(ctx, pc.LocalAddr().String(), query, time.Second)
	if err != nil {
		t.Fatalf("exchangeUDP: %v", err)
	}
	if string(got) != string(good) {
		t.Fatalf("exchangeUDP returned a stray datagram (%d bytes, want %d)", len(got), len(good))
	}
	reply, err := parseDNSReply(got)
	if err != nil {
		t.Fatalf("parseDNSReply: %v", err)
	}
	if len(reply.Answers) != 1 || reply.Answers[0].Data != "93.184.216.34" {
		t.Fatalf("parsed reply = %+v, want one A 93.184.216.34", reply)
	}
}
