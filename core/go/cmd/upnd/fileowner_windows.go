//go:build windows

package main

import "os"

// fileOwner is a no-op on Windows: a temp file created next to the target
// inherits the directory's ACL, which is what the service needs.
func fileOwner(os.FileInfo) (uid, gid int) { return -1, -1 }

func chownFile(*os.File, int, int) error { return nil }
