//go:build linux

package smarttun

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// enableRecvTTL turns on IP_RECVTTL on a UDP socket so each datagram's TTL
// can be read back with ReadMsgUDP.
func enableRecvTTL(t *testing.T, c *net.UDPConn) {
	t.Helper()
	rc, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVTTL, 1)
	}); err != nil {
		t.Fatal(err)
	}
	if serr != nil {
		t.Fatalf("IP_RECVTTL: %v", serr)
	}
}

// readDatagramTTL reads one datagram and returns it with its IPv4 TTL.
func readDatagramTTL(t *testing.T, c *net.UDPConn) ([]byte, int) {
	t.Helper()
	buf := make([]byte, 2048)
	oob := make([]byte, 64)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, oobn, _, _, err := c.ReadMsgUDP(buf, oob)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		t.Fatalf("control message: %v", err)
	}
	for _, m := range msgs {
		if m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_TTL && len(m.Data) >= 4 {
			return append([]byte(nil), buf[:n]...), int(binary.NativeEndian.Uint32(m.Data[:4]))
		}
	}
	t.Fatal("no IP_TTL control message on the received datagram")
	return nil, 0
}

// TestDataWriteDoesNotObserveFakeTTL checks the concurrency fix: while the
// fake ClientHello is sent with a low TTL, a concurrent non-handshake write
// (STUN keepalive or tunnel data) must wait for the TTL to be restored and
// leave with the socket's normal TTL.
func TestDataWriteDoesNotObserveFakeTTL(t *testing.T) {
	recv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer recv.Close()
	enableRecvTTL(t, recv)
	send, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	fake := FakeFromClientHello(clientHelloBody(130))
	pc, sh := New(send, Config{Strategy: StrategyFake, HandshakeMTU: 40, FakeTTL: 4}, "linux", Options{
		Fake: func() []byte { return fake },
	})
	if sh == nil {
		t.Fatal("fake must wrap the socket")
	}
	defer pc.Close()
	addr := recv.LocalAddr()
	origTTL := sh.origTTL

	// Hold the write lock like an in-progress shaped write (the fake's
	// TTL change) and start a data write from another goroutine.
	sh.writeMu.Lock()
	dataDone := make(chan error, 1)
	stun := []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4}
	go func() {
		_, err := pc.WriteTo(stun, addr)
		dataDone <- err
	}()
	select {
	case <-dataDone:
		t.Fatal("data write did not wait for the shaped write")
	case <-time.After(50 * time.Millisecond):
	}
	// While the lock is held, send the fake with TTL 4 (as preludeLocked
	// does inside a shaped write).
	if err := sh.writeWithTTLLocked(fake, addr, 4); err != nil {
		t.Fatalf("fake write: %v", err)
	}
	sh.writeMu.Unlock()
	if err := <-dataDone; err != nil {
		t.Fatalf("data write: %v", err)
	}

	gotFake, fakeTTL := readDatagramTTL(t, recv)
	if !bytes.Equal(gotFake, fake) {
		t.Fatal("first datagram is not the fake")
	}
	if fakeTTL != 4 {
		t.Fatalf("fake TTL = %d, want 4", fakeTTL)
	}
	gotData, dataTTL := readDatagramTTL(t, recv)
	if !bytes.Equal(gotData, stun) {
		t.Fatalf("second datagram = % x, want the STUN packet", gotData)
	}
	if dataTTL == 4 {
		t.Fatalf("data datagram left with the fake's low TTL (%d)", dataTTL)
	}
	if origTTL != 0 && dataTTL != origTTL {
		t.Fatalf("data TTL = %d, want the socket default %d", dataTTL, origTTL)
	}
}

// TestDataWritesDuringFakeHandshake hammers the data path from several
// goroutines while a shaped handshake (with fake + disorder) runs, under
// -race, and checks every data datagram arrives with a normal TTL and
// unchanged bytes.
func TestDataWritesDuringFakeHandshake(t *testing.T) {
	recv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer recv.Close()
	enableRecvTTL(t, recv)
	send, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	_ = recv.SetReadBuffer(1 << 20)
	fake := FakeFromClientHello(clientHelloBody(130))
	pc, _ := New(send, Config{Strategy: StrategyFake, HandshakeMTU: 64, FakeTTL: 4, JunkCount: 1}, "linux", Options{
		Fake: func() []byte { return fake },
	})
	defer pc.Close()
	addr := recv.LocalAddr()

	// Drain and classify what arrives.
	type seen struct {
		data []byte
		ttl  int
	}
	got := make(chan seen, 4096)
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = recv.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			buf := make([]byte, 2048)
			oob := make([]byte, 64)
			n, oobn, _, _, err := recv.ReadMsgUDP(buf, oob)
			if err != nil {
				continue
			}
			ttl := -1
			if msgs, err := unix.ParseSocketControlMessage(oob[:oobn]); err == nil {
				for _, m := range msgs {
					if m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_TTL && len(m.Data) >= 4 {
						ttl = int(binary.NativeEndian.Uint32(m.Data[:4]))
					}
				}
			}
			got <- seen{data: append([]byte(nil), buf[:n]...), ttl: ttl}
		}
	}()

	// Data writers.
	const writers, perWriter = 4, 50
	marker := []byte("data-packet-")
	done := make(chan error, writers)
	for w := 0; w < writers; w++ {
		go func(w int) {
			pkt := append([]byte{0x80, 0x01, 0, 0, 0x21, 0x12, 0xa4, 0x42}, marker...)
			pkt = append(pkt, byte('A'+w))
			for i := 0; i < perWriter; i++ {
				if _, err := pc.WriteTo(pkt, addr); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}(w)
	}
	// Shaped handshake at the same time.
	for _, f := range fragments(0, clientHelloBody(300), 64) {
		if _, err := pc.WriteTo(f, addr); err != nil {
			t.Fatalf("handshake WriteTo: %v", err)
		}
	}
	for w := 0; w < writers; w++ {
		if err := <-done; err != nil {
			t.Fatalf("data write: %v", err)
		}
	}
	// Collect what arrived.
	want := writers * perWriter
	dataSeen := 0
	fakeSeen := 0
	deadline := time.After(3 * time.Second)
	for dataSeen < want {
		select {
		case s := <-got:
			if bytes.Contains(s.data, marker) {
				dataSeen++
				if s.ttl == 4 {
					t.Fatalf("data datagram #%d left with the fake TTL 4", dataSeen)
				}
				if s.ttl < 0 {
					t.Fatal("data datagram arrived without a TTL")
				}
			} else if bytes.Equal(s.data, fake) {
				fakeSeen++
				if s.ttl != 4 {
					t.Fatalf("fake TTL = %d, want 4", s.ttl)
				}
			}
		case <-deadline:
			t.Fatalf("only %d of %d data datagrams arrived", dataSeen, want)
		}
	}
	close(stop)
	if fakeSeen != 1 {
		t.Fatalf("fake seen %d times, want 1", fakeSeen)
	}
}
