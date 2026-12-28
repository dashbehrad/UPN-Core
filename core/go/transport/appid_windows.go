//go:build windows

package transport

import (
	"net"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	tcpTableOwnerPidConnections = 4
	afInet                      = 2
	processQueryLimitedInfo     = 0x1000
)

type mibTcpRowOwnerPid struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPid  uint32
}

var (
	iphlpapiDLL                    = windows.NewLazySystemDLL("iphlpapi.dll")
	kernel32DLL                    = windows.NewLazySystemDLL("kernel32.dll")
	procGetExtendedTcpTable        = iphlpapiDLL.NewProc("GetExtendedTcpTable")
	procQueryFullProcessImageNameW = kernel32DLL.NewProc("QueryFullProcessImageNameW")
)

// detectClientApp resolves which process owns the local client socket that is
// connected to our proxy, using the Windows TCP owner-PID table.
func detectClientApp(localAddr, remoteAddr net.Addr) string {
	lt, ok1 := localAddr.(*net.TCPAddr)
	rt, ok2 := remoteAddr.(*net.TCPAddr)
	if !ok1 || !ok2 {
		return ""
	}
	proxyPort := lt.Port
	clientPort := rt.Port

	var size uint32
	procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPidConnections, 0)
	if size == 0 {
		return ""
	}
	buf := make([]byte, size+256)
	newSize := uint32(len(buf))
	r1, _, _ := procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&newSize)),
		0, afInet, tcpTableOwnerPidConnections, 0)
	if r1 != 0 {
		return ""
	}
	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	if count == 0 {
		return ""
	}
	rowSize := unsafe.Sizeof(mibTcpRowOwnerPid{})
	base := unsafe.Add(unsafe.Pointer(&buf[0]), 4)
	for i := uint32(0); i < count; i++ {
		row := (*mibTcpRowOwnerPid)(unsafe.Add(base, uintptr(i)*rowSize))
		if decodeWinPort(row.LocalPort) == clientPort && decodeWinPort(row.RemotePort) == proxyPort {
			return processImageName(row.OwningPid)
		}
	}
	return ""
}

func decodeWinPort(v uint32) int {
	return int((v&0xff)<<8 | (v>>8)&0xff)
}

func processImageName(pid uint32) string {
	if pid == 0 {
		return ""
	}
	h, err := windows.OpenProcess(processQueryLimitedInfo, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r1, _, _ := procQueryFullProcessImageNameW.Call(uintptr(h), 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r1 == 0 || size == 0 {
		return ""
	}
	path := windows.UTF16ToString(buf[:size])
	return strings.ToLower(filepath.Base(path))
}
