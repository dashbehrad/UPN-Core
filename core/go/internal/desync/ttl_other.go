//go:build !linux && !windows

package desync

// setTTL is not available on this platform.
func (o *tcpOps) setTTL(int) error {
	return ErrTTLUnsupported
}

// restoreTTL does nothing: setTTL never changes the TTL here.
func (o *tcpOps) restoreTTL() error {
	return nil
}
