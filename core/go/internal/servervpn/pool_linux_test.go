//go:build linux

package servervpn

import "testing"

func newPoolTestServer() *RawServer {
	return &RawServer{
		poolFrom: 0x0a580002, // 10.88.0.2
		poolSize: 3,
		nextIP:   0x0a580002,
		clients:  make(map[[4]byte]*rawClient),
		reserved: make(map[[4]byte]bool),
	}
}

func TestReserveAndReleaseWrapAround(t *testing.T) {
	s := newPoolTestServer()
	var got [][4]byte
	for i := 0; i < 3; i++ {
		ip, err := s.Reserve()
		if err != nil {
			t.Fatalf("reserve %d failed: %v", i, err)
		}
		got = append(got, ip)
	}
	if _, err := s.Reserve(); err == nil {
		t.Fatal("expected pool exhaustion error")
	}
	if FormatIPv4(got[0]) != "10.88.0.2" || FormatIPv4(got[1]) != "10.88.0.3" || FormatIPv4(got[2]) != "10.88.0.4" {
		t.Fatalf("unexpected allocation order: %v %v %v", FormatIPv4(got[0]), FormatIPv4(got[1]), FormatIPv4(got[2]))
	}
	s.Release(got[1])
	again, err := s.Reserve()
	if err != nil {
		t.Fatalf("reserve after release failed: %v", err)
	}
	if FormatIPv4(again) != "10.88.0.3" {
		t.Fatalf("expected released address to be reused first, got %s", FormatIPv4(again))
	}
	for _, ip := range got {
		s.Release(ip)
	}
	if len(s.reserved) != 0 {
		t.Fatalf("expected reserved map to be empty, got %d", len(s.reserved))
	}
}
