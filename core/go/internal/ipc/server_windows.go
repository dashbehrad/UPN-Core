//go:build windows

package ipc

import (
	"os"

	"golang.org/x/sys/windows"
)

func (s *Server) ListenAndServe(pipePath string) error {
	mutexName, err := windows.UTF16PtrFromString(`Local\UPNCoreDaemonMutex`)
	if err == nil {
		hMutex, mErr := windows.CreateMutex(nil, false, mutexName)
		if mErr == windows.ERROR_ALREADY_EXISTS {
			if hMutex != 0 {
				_ = windows.CloseHandle(hMutex)
			}
			// Another upnd.exe instance is already serving the Named Pipe.
			return nil
		}
		if hMutex != 0 {
			defer windows.CloseHandle(hMutex)
		}
	}

	pipeName, err := windows.UTF16PtrFromString(pipePath)
	if err != nil {
		return err
	}

	for {
		h, err := windows.CreateNamedPipe(
			pipeName,
			windows.PIPE_ACCESS_DUPLEX,
			windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT,
			windows.PIPE_UNLIMITED_INSTANCES,
			64*1024,
			64*1024,
			0,
			nil,
		)
		if err != nil {
			return err
		}

		err = windows.ConnectNamedPipe(h, nil)
		if err != nil && err != windows.ERROR_PIPE_CONNECTED {
			_ = windows.CloseHandle(h)
			continue
		}

		f := os.NewFile(uintptr(h), pipePath)
		go s.handleConn(f)
	}
}
