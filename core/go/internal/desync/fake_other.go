//go:build !linux && !windows

package desync

// FakeSupported reports whether the platform has a fake-prefix send path. It
// is true on Linux (including Android) and Windows, and false elsewhere.
func FakeSupported() bool { return false }

// sendFakePrefix is not available on this platform: it consumes no sequence
// space and returns ErrFakeUnsupported, so the caller sends the real hello.
func (o *tcpOps) sendFakePrefix(fake, real []byte) (int, error) {
	return 0, ErrFakeUnsupported
}
