//go:build windows

package ipc

import (
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// daemonMutexName is the single-instance mutex of upnd.
	daemonMutexName = `Local\UPNCoreDaemonMutex`
	// daemonYieldEventName is the manual-reset event an unelevated daemon
	// waits on and an elevated daemon signals to take the IPC over.
	daemonYieldEventName = `Local\UPNCoreDaemonYield`
	// daemonTakeoverWait bounds how long an elevated daemon waits for a
	// running unelevated instance to disconnect and release the IPC.
	daemonTakeoverWait = 20 * time.Second
	daemonTakeoverPoll = 250 * time.Millisecond
)

// createDaemonYieldEvent creates the event an unelevated daemon waits on. It
// is created by the unelevated instance (same user, medium integrity), so an
// elevated instance running as the same user can open and signal it.
func createDaemonYieldEvent() windows.Handle {
	name, err := windows.UTF16PtrFromString(daemonYieldEventName)
	if err != nil {
		return 0
	}
	h, err := windows.CreateEvent(nil, 1, 0, name)
	if h == 0 {
		log.Printf("warning: cannot create %s: %v", daemonYieldEventName, err)
		return 0
	}
	return h
}

// signalDaemonYield asks a running unelevated upnd to hand the IPC over. It
// reports whether an unelevated instance was there to receive the signal.
func signalDaemonYield() bool {
	name, err := windows.UTF16PtrFromString(daemonYieldEventName)
	if err != nil {
		return false
	}
	h, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, name)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	return windows.SetEvent(h) == nil
}

// acquireDaemonMutex takes the single-instance mutex. An elevated instance
// first asks a running unelevated instance to yield: the desktop app starts
// upnd unelevated, so that instance may hold the mutex while UAC finishes.
// Without this handover the unelevated daemon would keep the mutex and the
// elevated one would exit silently, leaving TUN mode unavailable. owned is
// false when another instance is already serving and this process should exit.
func acquireDaemonMutex(elevated bool) (handle windows.Handle, owned bool) {
	name, err := windows.UTF16PtrFromString(daemonMutexName)
	if err != nil {
		log.Printf("warning: cannot build mutex name %s: %v", daemonMutexName, err)
		return 0, true
	}
	deadline := time.Now()
	if elevated && signalDaemonYield() {
		log.Printf("upnd: asked the running unelevated instance to yield the IPC; waiting up to %s for it", daemonTakeoverWait)
		deadline = time.Now().Add(daemonTakeoverWait)
	}
	for {
		h, mErr := windows.CreateMutex(nil, false, name)
		switch {
		case mErr == nil && h != 0:
			return h, true
		case mErr == windows.ERROR_ALREADY_EXISTS:
			if h != 0 {
				_ = windows.CloseHandle(h)
			}
		default:
			log.Printf("warning: cannot create %s: %v (continuing without the single-instance guard)", daemonMutexName, mErr)
			return 0, true
		}
		if !time.Now().Before(deadline) {
			log.Printf("upnd: another upnd instance is already serving (%s is held); exiting (elevated=%v)", daemonMutexName, elevated)
			return 0, false
		}
		time.Sleep(daemonTakeoverPoll)
	}
}

// yieldToElevated disconnects the session (which restores the Windows system
// proxy), stops the listeners and removes the advertised port file, then
// returns so main exits cleanly and the elevated instance can take over.
func (s *Server) yieldToElevated() error {
	log.Printf("upnd: an elevated upnd instance is taking over the IPC; disconnecting and exiting")
	_ = s.ctrl.Disconnect()
	_ = s.Close()
	return nil
}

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
	elevated := windows.GetCurrentProcessToken().IsElevated()
	hMutex, owned := acquireDaemonMutex(elevated)
	if !owned {
		// Another upnd.exe instance is already serving the IPC.
		return nil
	}
	if hMutex != 0 {
		defer windows.CloseHandle(hMutex)
	}

	// An unelevated instance watches the yield event so an elevated instance
	// started later (UAC, the installer, "Run as administrator") can take the
	// IPC over instead of exiting behind a mutex this process holds.
	var yieldCh chan struct{}
	if !elevated {
		if hEv := createDaemonYieldEvent(); hEv != 0 {
			defer windows.CloseHandle(hEv)
			yieldCh = make(chan struct{})
			go func() {
				if ev, werr := windows.WaitForSingleObject(hEv, windows.INFINITE); werr == nil && ev == windows.WAIT_OBJECT_0 {
					close(yieldCh)
				}
			}()
		}
	}
	// waitYield blocks until an elevated instance takes over (returning nil)
	// or, without a yield channel, forever.
	waitYield := func() error {
		if yieldCh == nil {
			select {}
		}
		<-yieldCh
		return s.yieldToElevated()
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
			return waitYield()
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
			return waitYield()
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
		select {
		case <-yieldCh:
			return s.yieldToElevated()
		case lastErr = <-errCh:
			log.Printf("warning: named pipe listener stopped: %v", lastErr)
		}
	}
	if loopbackErr == nil {
		log.Printf("warning: all named pipe listeners stopped; serving loopback TCP IPC only")
		return waitYield()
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
