//go:build windows

package ipc

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// pipeSecurityAttributes builds a protected DACL that grants access only to
// the current user, SYSTEM and Administrators, so other local accounts cannot
// connect to the privileged Core pipe.
func pipeSecurityAttributes() (*windows.SecurityAttributes, func(), error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, nil, err
	}
	sddl := fmt.Sprintf("D:P(A;;GA;;;%s)(A;;GA;;;SY)(A;;GA;;;BA)", user.User.Sid.String())
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, nil, err
	}
	attrs := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}
	release := func() {
		_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(sd)))
	}
	return attrs, release, nil
}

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
	attrs, releaseAttrs, err := pipeSecurityAttributes()
	if err != nil {
		return fmt.Errorf("build named pipe security descriptor: %w", err)
	}
	defer releaseAttrs()

	for {
		h, err := windows.CreateNamedPipe(
			pipeName,
			windows.PIPE_ACCESS_DUPLEX,
			windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT,
			windows.PIPE_UNLIMITED_INSTANCES,
			64*1024,
			64*1024,
			0,
			attrs,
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
		select {
		case s.slots <- struct{}{}:
			go func() {
				defer func() { <-s.slots }()
				s.handleConn(f)
			}()
		default:
			_ = f.Close()
		}
	}
}
