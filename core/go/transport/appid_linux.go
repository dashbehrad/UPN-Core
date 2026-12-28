//go:build linux

package transport

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// detectClientApp finds the process that owns the local client socket by
// matching the connection in /proc/net/tcp and resolving its inode.
func detectClientApp(localAddr, remoteAddr net.Addr) string {
	lt, ok1 := localAddr.(*net.TCPAddr)
	rt, ok2 := remoteAddr.(*net.TCPAddr)
	if !ok1 || !ok2 {
		return ""
	}
	inode := findSocketInode(rt.Port, lt.Port)
	if inode == "" {
		return ""
	}
	needle := "socket:[" + inode + "]"
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return ""
	}
	for _, proc := range procs {
		if !proc.IsDir() {
			continue
		}
		pid := proc.Name()
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}
		fds, err := os.ReadDir(filepath.Join("/proc", pid, "fd"))
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join("/proc", pid, "fd", fd.Name()))
			if err == nil && link == needle {
				comm, _ := os.ReadFile(filepath.Join("/proc", pid, "comm"))
				return strings.ToLower(strings.TrimSpace(string(comm)))
			}
		}
	}
	return ""
}

func findSocketInode(localPort, remotePort int) string {
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) < 10 {
				continue
			}
			if parseProcPort(fields[1]) == localPort && parseProcPort(fields[2]) == remotePort {
				return fields[9]
			}
		}
	}
	return ""
}

func parseProcPort(addr string) int {
	idx := strings.LastIndexByte(addr, ':')
	if idx < 0 {
		return -1
	}
	value, err := strconv.ParseInt(addr[idx+1:], 16, 32)
	if err != nil {
		return -1
	}
	return int(value)
}
