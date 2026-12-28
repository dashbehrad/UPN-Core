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
//
// The SACL adds a Medium mandatory integrity label. Without it, a pipe created
// by an elevated upnd (for example started as administrator or by the
// installer) inherits the creator's High integrity level, and Mandatory
// Integrity Control rejects connections from the normal, non-elevated desktop
// app with access denied.
func pipeSecurityAttributes() (*windows.SecurityAttributes, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sddl := fmt.Sprintf("D:P(A;;GA;;;%s)(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NW;;;ME)", user.User.Sid.String())
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	// The descriptor returned by SecurityDescriptorFromString lives on the Go
	// heap and is kept alive through attrs for the lifetime of the listener; it
	// must not be passed to LocalFree.
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}, nil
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
	attrs, err := pipeSecurityAttributes()
	if err != nil {
		return fmt.Errorf("build named pipe security descriptor: %w", err)
	}

	// Keep several pipe instances listening concurrently. The desktop app
	// polls while user actions run in parallel, and a single pending instance
	// makes simultaneous connects fail with ERROR_PIPE_BUSY or
	// ERROR_FILE_NOT_FOUND.
	const concurrentListeners = 8
	errCh := make(chan error, concurrentListeners)
	for i := 0; i < concurrentListeners; i++ {
		go func() { errCh <- s.servePipe(pipeName, attrs, pipePath) }()
	}
	return <-errCh
}

func (s *Server) servePipe(pipeName *uint16, attrs *windows.SecurityAttributes, pipePath string) error {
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
			go func(file *os.File) {
				defer func() { <-s.slots }()
				s.handleConn(file)
			}(f)
		default:
			_ = f.Close()
		}
	}
}
