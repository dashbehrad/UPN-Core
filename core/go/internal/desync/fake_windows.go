//go:build windows

package desync

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
)

// fakeFileSeq numbers the temporary files of sendFakePrefix.
var fakeFileSeq atomic.Uint64

// fakeSendTimeout bounds how long sendFakePrefix waits for an asynchronous
// TransmitFile to finish queueing the fake bytes.
const fakeSendTimeout = 2 * time.Second

// FakeSupported reports whether the platform has a fake-prefix send path. It
// is true on Linux (including Android) and Windows; the fake mode still falls
// back to the real hello when the send fails at run time. On Windows the path
// is best-effort and has not been verified on a real machine yet (see
// sendFakePrefix).
func FakeSupported() bool { return true }

// sendFakePrefix queues fake as the next bytes of the connection with the TTL
// the caller has already set, then rewrites the file the bytes came from with
// real so the kernel's retransmission carries the real bytes.
//
// This is the Windows variant of the ByeDPI technique: the fake prefix is
// written to a temporary file, TransmitFile sends it from the file cache, and
// the file is then overwritten from offset 0 with the real prefix so the
// cached pages the send queue refers to hold real bytes. Only the socket
// handle is used, so no driver or administrator rights are needed.
//
// Go opens its sockets non-blocking, so TransmitFile is issued with an
// OVERLAPPED bound to an event and TF_USE_KERNEL_APC|TF_WRITE_BEHIND, the way
// ByeDPI does it: it usually returns ERROR_IO_PENDING, the call waits (bounded
// by fakeSendTimeout) for the event, and only once the fake bytes are queued
// is the file rewritten with the real prefix. A synchronous TransmitFile on a
// non-blocking socket could instead return WSAEWOULDBLOCK, and whether it
// leaves the send queue referencing the file cache pages (rather than a copy)
// has to be verified on real hardware.
//
// NOTE: this path was written on Linux and could not be exercised there. It
// needs a real Windows test: if the kernel copies the file bytes instead of
// referencing the cache pages, the retransmission would still carry the fake
// bytes and the connection would fail. That is why Windows defaults to the
// disorder strategy (desync.DefaultConfigForGOOS("windows")) instead of auto.
//
// The returned count is how many bytes were queued and already replaced with
// real: the caller writes real[n:] and the rest of the hello itself. A count
// of zero with an error means no sequence space was consumed, so the caller
// can send the whole real hello. Panics are turned into errors so that a
// failure in this unverified path falls back like any other error.
//
// The caller must have set the low TTL with setTTL before calling and must
// restore the default TTL after it returns.
func (o *tcpOps) sendFakePrefix(fake, real []byte) (n int, err error) {
	defer func() {
		if r := recover(); r != nil {
			n, err = 0, fmt.Errorf("desync: fake prefix panicked: %v", r)
		}
	}()
	if err := o.checkFakeUseful(); err != nil {
		return 0, err
	}
	if len(fake) == 0 {
		return 0, errors.New("desync: fake prefix is empty")
	}
	if len(real) < len(fake) {
		return 0, fmt.Errorf("desync: fake prefix of %d bytes is longer than the real prefix of %d bytes", len(fake), len(real))
	}
	n = len(fake)

	name := filepath.Join(os.TempDir(), fmt.Sprintf("upn-desync-%d-%d.tmp", os.Getpid(), fakeFileSeq.Add(1)))
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, fmt.Errorf("desync: fake file name: %w", err)
	}
	file, err := windows.CreateFile(namePtr,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.CREATE_ALWAYS,
		windows.FILE_ATTRIBUTE_TEMPORARY|windows.FILE_FLAG_DELETE_ON_CLOSE,
		0)
	if err != nil {
		return 0, fmt.Errorf("desync: create the fake file: %w", err)
	}
	defer windows.CloseHandle(file)

	if err := writeFileFromStart(file, fake[:n]); err != nil {
		return 0, fmt.Errorf("desync: write the fake prefix to the file: %w", err)
	}

	// The event is signaled when the asynchronous TransmitFile completes. A
	// manual-reset event stays signaled, so a completion that happens before
	// the wait is not lost.
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, fmt.Errorf("desync: create the fake-send event: %w", err)
	}
	defer windows.CloseHandle(event)

	// The OVERLAPPED must outlive TransmitFile: the kernel writes the result
	// into it when the pending I/O completes. It lives on the heap and is kept
	// alive until after the wait below.
	ov := new(windows.Overlapped)
	ov.HEvent = event

	raw, err := o.conn.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("desync: control socket: %w", err)
	}
	var sockHandle windows.Handle
	var tfErr error
	if err := raw.Control(func(fd uintptr) {
		sockHandle = windows.Handle(fd)
		// TF_USE_KERNEL_APC and TF_WRITE_BEHIND are defined by x/sys/windows;
		// both are what ByeDPI passes for the asynchronous fake send.
		tfErr = windows.TransmitFile(sockHandle, file, uint32(n), 0, ov, nil, windows.TF_USE_KERNEL_APC|windows.TF_WRITE_BEHIND)
	}); err != nil {
		return 0, fmt.Errorf("desync: control socket: %w", err)
	}

	queued := n
	if tfErr != nil {
		if !errors.Is(tfErr, windows.ERROR_IO_PENDING) {
			return 0, fmt.Errorf("desync: TransmitFile the fake prefix: %w", tfErr)
		}
		ev, werr := windows.WaitForSingleObject(event, uint32(fakeSendTimeout/time.Millisecond))
		if werr != nil {
			return 0, fmt.Errorf("desync: waiting for TransmitFile: %w", werr)
		}
		if ev == uint32(windows.WAIT_TIMEOUT) {
			// Nothing is known to be queued. Cancel the pending I/O so a late
			// completion cannot consume sequence space behind the caller's
			// back, and let the caller send the whole real hello.
			_ = windows.CancelIoEx(sockHandle, ov)
			return 0, fmt.Errorf("desync: TransmitFile the fake prefix: timed out after %s", fakeSendTimeout)
		}
		var done uint32
		gerr := windows.GetOverlappedResult(sockHandle, ov, &done, false)
		if done > 0 {
			// Whatever reached the queue must hold the real bytes before the
			// caller can retransmit or report a failure.
			if err := writeFileFromStart(file, real[:done]); err != nil {
				return int(done), fmt.Errorf("desync: rewrite the fake file with the real prefix: %w", err)
			}
		}
		if gerr != nil {
			return int(done), fmt.Errorf("desync: TransmitFile the fake prefix: %w", gerr)
		}
		queued = int(done)
	}
	runtime.KeepAlive(ov)
	if queued <= 0 {
		return 0, errors.New("desync: TransmitFile queued no bytes")
	}
	if queued > n {
		queued = n
	}

	// The fake bytes are queued: rewrite the file from offset 0 with the real
	// bytes so the send queue's references to the file cache pages now hold
	// real bytes and the retransmission sends them. A partial send is reported
	// as the bytes it queued; the caller writes the rest itself.
	if err := writeFileFromStart(file, real[:queued]); err != nil {
		return queued, fmt.Errorf("desync: rewrite the fake file with the real prefix: %w", err)
	}
	return queued, nil
}

// writeFileFromStart writes p to file from offset 0.
func writeFileFromStart(file windows.Handle, p []byte) error {
	if _, err := windows.Seek(file, 0, io.SeekStart); err != nil {
		return err
	}
	for len(p) > 0 {
		var done uint32
		if err := windows.WriteFile(file, p, &done, nil); err != nil {
			return err
		}
		if done == 0 {
			return io.ErrShortWrite
		}
		p = p[done:]
	}
	return nil
}
