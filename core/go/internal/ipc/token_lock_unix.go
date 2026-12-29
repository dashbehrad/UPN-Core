//go:build !windows

package ipc

import (
	"fmt"
	"os"
	"syscall"
)

// lockTokenFile takes an exclusive advisory lock that serializes IPC token
// creation between processes. The kernel drops the lock automatically if the
// process exits, so a crash never leaves a stale lock behind.
func lockTokenFile(lockPath string) (func(), error) {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open IPC token lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock IPC token: %w", err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
