//go:build windows

package desync

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"

	"golang.org/x/sys/windows"
)

// fakeFileSeq numbers the temporary files of sendFakePrefix.
var fakeFileSeq atomic.Uint64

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
// NOTE: this path was written on Linux and could not be exercised there. It
// needs a real Windows test. In particular, whether a synchronous TransmitFile
// leaves the send queue referencing the file cache pages (so the retransmission
// picks up the rewritten bytes) has to be verified: if it copies the data
// instead, the retransmitted bytes would still be the fake ones and the
// connection would fail, and the caller's fallback cannot help once sequence
// space is consumed. ByeDPI issues TransmitFile asynchronously with
// TF_USE_KERNEL_APC|TF_WRITE_BEHIND and an event for this reason, and also
// because TransmitFile on a non-blocking socket (which is how Go opens its
// sockets) may return ERROR_IO_PENDING; that is the first thing to try if the
// synchronous call fails.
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

	raw, err := o.conn.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("desync: control socket: %w", err)
	}
	var tfErr error
	if err := raw.Control(func(fd uintptr) {
		tfErr = windows.TransmitFile(windows.Handle(fd), file, uint32(n), 0, nil, nil, 0)
	}); err != nil {
		return 0, fmt.Errorf("desync: control socket: %w", err)
	}
	if tfErr != nil {
		return 0, fmt.Errorf("desync: TransmitFile the fake prefix: %w", tfErr)
	}

	// The fake bytes are queued: rewrite the file from offset 0 with the real
	// bytes so the send queue's references to the file cache pages now hold
	// real bytes and the retransmission sends them.
	if err := writeFileFromStart(file, real[:n]); err != nil {
		return n, fmt.Errorf("desync: rewrite the fake file with the real prefix: %w", err)
	}
	return n, nil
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
