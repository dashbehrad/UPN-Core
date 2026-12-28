package transport

import (
	"context"
	"net"
	"time"
)

// tuneConn applies the bridge tuning used for DPI-resistant tunnels: large
// socket buffers, immediate ACKs and the platform MSS clamp.
func tuneConn(conn net.Conn) {
	tcp := underlyingTCP(conn)
	if tcp == nil {
		return
	}
	_ = tcp.SetNoDelay(true)
	_ = tcp.SetKeepAlive(true)
	_ = tcp.SetReadBuffer(256 * 1024)
	_ = tcp.SetWriteBuffer(96 * 1024)
	setMSS(tcp, 1220)
}

func dialTuned(ctx context.Context, endpoint string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout: 8 * time.Second,
		Control: mssControl,
	}
	conn, err := dialer.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return nil, err
	}
	tuneConn(conn)
	return conn, nil
}
