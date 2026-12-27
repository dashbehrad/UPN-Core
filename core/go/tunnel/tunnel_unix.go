//go:build !windows

package tunnel

import "os"

func checkPrivileged() bool {
	return os.Geteuid() == 0
}
