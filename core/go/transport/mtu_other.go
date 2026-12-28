//go:build !linux

package transport

import "context"

// PathMTU is only implemented on Linux.
func PathMTU(ctx context.Context, endpoint string) (int, error) {
	return 0, nil
}
