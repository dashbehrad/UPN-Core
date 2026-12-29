package netem

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// udpEcho starts a UDP echo server and returns its address and a counter of
// datagrams echoed.
func udpEcho(t *testing.T) (*net.UDPConn, *atomic.Uint64) {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var n atomic.Uint64
	go func() {
		buf := make([]byte, 65535)
		for {
			m, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			n.Add(1)
			_, _ = c.WriteToUDP(buf[:m], from)
		}
	}()
	t.Cleanup(func() { c.Close() })
	return c, &n
}

func dialProxy(t *testing.T, p *Proxy) *net.UDPConn {
	t.Helper()
	raddr, err := net.ResolveUDPAddr("udp4", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialUDP("udp4", nil, raddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestProxyForwardsBothWays(t *testing.T) {
	echo, _ := udpEcho(t)
	p, err := Start(Config{Listen: "127.0.0.1:0", Target: echo.LocalAddr().String()})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if p.Port() == 0 || p.Addr() == echo.LocalAddr().String() {
		t.Fatalf("proxy addr %s", p.Addr())
	}
	c := dialProxy(t, p)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	for i := 0; i < 20; i++ {
		if _, err := c.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if string(buf[:n]) != "ping" {
			t.Fatalf("echo = %q", buf[:n])
		}
	}
	st := p.Stats()
	if st.Up != 20 || st.Down != 20 || st.DroppedUp != 0 || st.DroppedDown != 0 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestProxyLossRate(t *testing.T) {
	echo, _ := udpEcho(t)
	p, err := Start(Config{Listen: "127.0.0.1:0", Target: echo.LocalAddr().String(), Loss: 0.30, Seed: 7})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	c := dialProxy(t, p)
	const sent = 4000
	for i := 0; i < sent; i++ {
		if _, err := c.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		// Pace slightly so the socket buffers do not overflow and look like
		// loss the proxy never counted.
		if i%50 == 49 {
			time.Sleep(time.Millisecond)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if p.Stats().Up == sent {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st := p.Stats()
	if st.Up != sent {
		t.Fatalf("up = %d, want %d", st.Up, sent)
	}
	if st.DroppedUp+st.DeliveredUp != sent {
		t.Fatalf("dropped+delivered up = %d, want %d", st.DroppedUp+st.DeliveredUp, sent)
	}
	rate := float64(st.DroppedUp) / float64(sent)
	if rate < 0.26 || rate > 0.34 {
		t.Fatalf("up loss rate = %.3f, want ~0.30", rate)
	}
	// The server side gets the same loss in the other direction.
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if p.Stats().DroppedDown+p.Stats().DeliveredDown == st.DeliveredUp {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st = p.Stats()
	if st.Down != st.DeliveredUp {
		t.Fatalf("down = %d, want %d (every delivered-up datagram is echoed)", st.Down, st.DeliveredUp)
	}
	downRate := float64(st.DroppedDown) / float64(st.Down)
	if downRate < 0.26 || downRate > 0.34 {
		t.Fatalf("down loss rate = %.3f, want ~0.30", downRate)
	}
}

func TestProxyDelayAddsRoundTrip(t *testing.T) {
	echo, _ := udpEcho(t)
	const oneWay = 25 * time.Millisecond
	p, err := Start(Config{Listen: "127.0.0.1:0", Target: echo.LocalAddr().String(), Delay: oneWay})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	c := dialProxy(t, p)
	var total time.Duration
	const n = 10
	for i := 0; i < n; i++ {
		start := time.Now()
		if _, err := c.Write([]byte("d")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 8)
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Read(buf); err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		total += time.Since(start)
	}
	avg := total / n
	// RTT = 2*oneWay = 50 ms plus scheduling slop; allow a small band.
	if avg < 45*time.Millisecond || avg > 120*time.Millisecond {
		t.Fatalf("average RTT = %v, want ~%v", avg, 2*oneWay)
	}
}

func TestProxyRejectsBadConfig(t *testing.T) {
	if _, err := Start(Config{Listen: "127.0.0.1:0", Target: "127.0.0.1:9", Loss: 1}); err == nil {
		t.Fatal("loss 1.0 accepted")
	}
	if _, err := Start(Config{Listen: "127.0.0.1:0", Target: "127.0.0.1:9", Delay: -time.Second}); err == nil {
		t.Fatal("negative delay accepted")
	}
}

func TestProxyFreezeDropsAndRecovers(t *testing.T) {
	echo, _ := udpEcho(t)
	p, err := Start(Config{Listen: "127.0.0.1:0", Target: echo.LocalAddr().String()})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	c := dialProxy(t, p)

	// Warm up so the proxy learns the client address.
	if _, err := c.Write([]byte("warm")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(buf); err != nil {
		t.Fatal(err)
	}

	p.SetFrozen(true)
	for i := 0; i < 10; i++ {
		if _, err := c.Write([]byte("lost")); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if p.Stats().FrozenUp == 10 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	st := p.Stats()
	if st.FrozenUp != 10 || st.DroppedUp != 0 || st.DeliveredUp != 1 {
		t.Fatalf("frozen stats = %+v", st)
	}
	// Nothing comes back while the link is down.
	_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := c.Read(buf); err == nil {
		t.Fatal("read succeeded while frozen")
	}

	p.SetFrozen(false)
	if _, err := c.Write([]byte("back")); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("read after unfreeze: %v", err)
	}
	if string(buf[:n]) != "back" {
		t.Fatalf("echo = %q", buf[:n])
	}
	if st := p.Stats(); st.FrozenUp != 10 || st.DeliveredUp != 2 || st.DeliveredDown != 2 {
		t.Fatalf("after unfreeze stats = %+v", st)
	}
}
