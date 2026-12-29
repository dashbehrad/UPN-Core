package transport

import (
	"net"
)

// tuneConn applies socket tuning to direct (split-tunnel bypass) connections.
// Tunneled connections are s-N streams inside DTLS and have no TCP socket to
// tune.
func tuneConn(conn net.Conn) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tcp.SetNoDelay(true)
	_ = tcp.SetKeepAlive(true)
}
