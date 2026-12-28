//go:build linux

package servervpn

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

type fakeTun struct {
	deliver chan []byte
	written chan []byte
}

func newFakeTun() *fakeTun {
	return &fakeTun{
		deliver: make(chan []byte, 8),
		written: make(chan []byte, 8),
	}
}

func (f *fakeTun) Read(p []byte) (int, error) {
	pkt, ok := <-f.deliver
	if !ok {
		return 0, io.EOF
	}
	return copy(p, pkt), nil
}

func (f *fakeTun) Write(p []byte) (int, error) {
	cp := make([]byte, len(p))
	copy(cp, p)
	f.written <- cp
	return len(p), nil
}

func (f *fakeTun) Close() error {
	return nil
}

func ipv4Packet(src, dst [4]byte) []byte {
	pkt := make([]byte, 28)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	return pkt
}

func framePacket(pkt []byte) []byte {
	out := make([]byte, 2+len(pkt))
	binary.BigEndian.PutUint16(out[:2], uint16(len(pkt)))
	copy(out[2:], pkt)
	return out
}

func TestRawTunnelBidirectionalFraming(t *testing.T) {
	ft := newFakeTun()
	srv := &RawServer{
		cfg:      Config{MTU: 1380, DNS: "1.1.1.1"},
		tun:      ft,
		poolFrom: 0x0a580002,
		poolSize: 3,
		nextIP:   0x0a580002,
		clients:  make(map[[4]byte]*rawClient),
		reserved: make(map[[4]byte]bool),
	}
	go srv.readLoop()

	ip, err := srv.Reserve()
	if err != nil {
		t.Fatalf("reserve failed: %v", err)
	}
	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()

	go func() {
		defer serverSide.Close()
		srv.Handle(serverSide, bufio.NewReader(serverSide), ip)
	}()
	// Give Handle a moment to register the client.
	deadline := time.Now().Add(2 * time.Second)
	for {
		srv.mu.Lock()
		_, ready := srv.clients[ip]
		srv.mu.Unlock()
		if ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("client was not registered")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Client -> server: framed packet should land on the TUN device.
	outbound := ipv4Packet([4]byte{10, 88, 0, 2}, [4]byte{1, 1, 1, 1})
	if _, err := clientSide.Write(framePacket(outbound)); err != nil {
		t.Fatalf("write framed packet: %v", err)
	}
	select {
	case got := <-ft.written:
		if string(got) != string(outbound) {
			t.Fatalf("tun received unexpected packet")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for packet on tun device")
	}

	// Server -> client: packet addressed to the client VPN IP must be framed back.
	inbound := ipv4Packet([4]byte{1, 1, 1, 1}, ip)
	ft.deliver <- inbound
	var hdr [2]byte
	if _, err := io.ReadFull(clientSide, hdr[:]); err != nil {
		t.Fatalf("read frame header: %v", err)
	}
	length := int(binary.BigEndian.Uint16(hdr[:]))
	if length != len(inbound) {
		t.Fatalf("unexpected frame length %d, want %d", length, len(inbound))
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(clientSide, payload); err != nil {
		t.Fatalf("read frame payload: %v", err)
	}
	if string(payload) != string(inbound) {
		t.Fatal("client received unexpected packet")
	}

	// Packets for unknown destinations are dropped, not delivered to clients.
	other := ipv4Packet([4]byte{1, 1, 1, 1}, [4]byte{10, 88, 0, 99})
	ft.deliver <- other
	clientSide.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	buf := make([]byte, 1)
	if _, err := clientSide.Read(buf); err == nil {
		t.Fatal("unexpected data for unknown destination")
	}

	clientSide.Close()
	srv.Release(ip)
}

func TestRawTunnelDropsSpoofedSourceAndPrivateDestination(t *testing.T) {
	ft := newFakeTun()
	srv := &RawServer{
		cfg:      Config{MTU: 1380, DNS: "1.1.1.1"},
		tun:      ft,
		poolFrom: 0x0a580002,
		poolSize: 3,
		nextIP:   0x0a580002,
		clients:  make(map[[4]byte]*rawClient),
		reserved: make(map[[4]byte]bool),
	}
	go srv.readLoop()

	ip, err := srv.Reserve()
	if err != nil {
		t.Fatalf("reserve failed: %v", err)
	}
	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	go func() {
		defer serverSide.Close()
		srv.Handle(serverSide, bufio.NewReader(serverSide), ip)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		srv.mu.Lock()
		_, ready := srv.clients[ip]
		srv.mu.Unlock()
		if ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("client was not registered")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Source address not matching the assigned VPN IP must be dropped.
	spoofed := ipv4Packet([4]byte{10, 88, 0, 99}, [4]byte{1, 1, 1, 1})
	if _, err := clientSide.Write(framePacket(spoofed)); err != nil {
		t.Fatalf("write spoofed packet: %v", err)
	}
	// Private destinations (server LAN, gateway, metadata) must be dropped.
	for _, dst := range [][4]byte{{10, 88, 0, 1}, {192, 168, 1, 1}, {169, 254, 169, 254}, {127, 0, 0, 1}} {
		if _, err := clientSide.Write(framePacket(ipv4Packet(ip, dst))); err != nil {
			t.Fatalf("write private packet: %v", err)
		}
	}
	select {
	case pkt := <-ft.written:
		t.Fatalf("unauthorized packet reached TUN device: %v", pkt)
	case <-time.After(200 * time.Millisecond):
	}

	// Legitimate public traffic still flows.
	outbound := ipv4Packet(ip, [4]byte{1, 1, 1, 1})
	if _, err := clientSide.Write(framePacket(outbound)); err != nil {
		t.Fatalf("write public packet: %v", err)
	}
	select {
	case got := <-ft.written:
		if string(got) != string(outbound) {
			t.Fatal("tun received unexpected packet")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for public packet on tun device")
	}

	clientSide.Close()
	srv.Release(ip)
}
