//go:build !windows

package main

import (
	"errors"
	"os"
	"syscall"
)

// fileOwner returns the uid/gid of an existing file (-1 when unknown).
func fileOwner(fi os.FileInfo) (uid, gid int) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return -1, -1
	}
	return int(st.Uid), int(st.Gid)
}

// chownFile changes the owner of a freshly written temp file. A non-root
// caller cannot chown; that is not an error because it owns the file anyway.
func chownFile(f *os.File, uid, gid int) error {
	if uid < 0 && gid < 0 {
		return nil
	}
	if err := f.Chown(uid, gid); err != nil {
		if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EPERM) {
			return nil
		}
		return err
	}
	return nil
}
