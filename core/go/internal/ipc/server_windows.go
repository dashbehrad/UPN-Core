//go:build windows

package ipc

import (
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

func loopbackPortPath() string {
	if local := os.Getenv("LOCALAPPDATA"); local != "" {
		return filepath.Join(local, "UPN", "ipc-port")
	}
	return filepath.Join(os.TempDir(), "ipc-port")
}

// listenLoopback serves the same authenticated NDJSON protocol over a
// loopback TCP port and advertises the port in a file next to the IPC token.
// The desktop prefers this transport on Windows because it works regardless
// of named-pipe integrity level, ACL, or instance availability issues; the
// named pipe remains available for compatibility.
func (s *Server) listenLoopback() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Printf("warning: loopback IPC listener unavailable: %v", err)
		return err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	portPath := s.portPath
	if portPath == "" {
		portPath = loopbackPortPath()
	}
	s.mu.Lock()
	s.loopback = ln
	s.loopbackPort = port
	s.loopbackPortFile = portPath
	s.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(portPath), 0o700); err == nil {
		if err := os.WriteFile(portPath, []byte(fmt.Sprintf("%d\n", port)), 0o600); err != nil {
			log.Printf("warning: write loopback IPC port file: %v", err)
		}
	}
	log.Printf("upnd loopback IPC listening on 127.0.0.1:%d", port)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case s.slots <- struct{}{}:
				go func(c net.Conn) {
					defer func() { <-s.slots }()
					// Review M14: the server proves it knows the IPC token
					// before the client sends any request on this listener.
					if err := loopbackHandshake(c, s.authToken); err != nil {
						_ = c.Close()
						return
					}
					s.handleConn(c)
				}(conn)
			default:
				_ = conn.Close()
			}
		}
	}()
	return nil
}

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
	loopbackErr := s.listenLoopback()

	attrs, pipeErr := pipeSecurityAttributes()
	if pipeErr != nil {
		if loopbackErr == nil {
			log.Printf("warning: named pipe unavailable (%v); serving loopback TCP IPC only", pipeErr)
			select {}
		}
		return fmt.Errorf("build named pipe security descriptor: %w", pipeErr)
	}

	// Review L10: the first instance is created here with
	// FILE_FLAG_FIRST_PIPE_INSTANCE, so it fails if another process already
	// squats on \\.\pipe\upn-core-v1 instead of attaching to the squatter's
	// pipe. Every instance also sets PIPE_REJECT_REMOTE_CLIENTS.
	firstHandle, err := windows.CreateNamedPipe(
		pipeName,
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		windows.PIPE_UNLIMITED_INSTANCES,
		64*1024,
		64*1024,
		0,
		attrs,
	)
	if err != nil {
		if loopbackErr == nil {
			log.Printf("warning: named pipe %s unavailable (%v); serving loopback TCP IPC only", pipePath, err)
			select {}
		}
		return fmt.Errorf("create named pipe %s: %w", pipePath, err)
	}

	// Keep several pipe instances listening concurrently. The desktop app
	// polls while user actions run in parallel, and a single pending instance
	// makes simultaneous connects fail with ERROR_PIPE_BUSY or
	// ERROR_FILE_NOT_FOUND.
	const concurrentListeners = 8
	errCh := make(chan error, concurrentListeners)
	for i := 0; i < concurrentListeners; i++ {
		first := windows.Handle(0)
		if i == 0 {
			first = firstHandle
		}
		go func(first windows.Handle) { errCh <- s.servePipe(pipeName, attrs, pipePath, first) }(first)
	}
	var lastErr error
	for stopped := 0; stopped < concurrentListeners; stopped++ {
		lastErr = <-errCh
		log.Printf("warning: named pipe listener stopped: %v", lastErr)
	}
	if loopbackErr == nil {
		log.Printf("warning: all named pipe listeners stopped; serving loopback TCP IPC only")
		select {}
	}
	if lastErr != nil {
		return lastErr
	}
	return fmt.Errorf("named pipe listeners stopped and loopback TCP unavailable: %v", loopbackErr)
}

func (s *Server) servePipe(pipeName *uint16, attrs *windows.SecurityAttributes, pipePath string, first windows.Handle) error {
	for {
		h := first
		first = 0
		if h == 0 {
			var err error
			h, err = windows.CreateNamedPipe(
				pipeName,
				windows.PIPE_ACCESS_DUPLEX,
				windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
				windows.PIPE_UNLIMITED_INSTANCES,
				64*1024,
				64*1024,
				0,
				attrs,
			)
			if err != nil {
				return err
			}
		}

		err := windows.ConnectNamedPipe(h, nil)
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
