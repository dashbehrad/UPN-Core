//go:build !windows

package sysproxy

import (
	"errors"
	"testing"
)

// TestEnableUnsupportedOnUnix exercises the real platform manager on Linux:
// Enable must fail with an error that matches ErrUnsupported so the
// controller can fall back to the local proxy only (M12).
func TestEnableUnsupportedOnUnix(t *testing.T) {
	err := Enable("127.0.0.1:1")
	if err == nil {
		t.Fatal("Enable on a non-Windows platform must not report success")
	}
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Enable error = %v, want ErrUnsupported", err)
	}
}
