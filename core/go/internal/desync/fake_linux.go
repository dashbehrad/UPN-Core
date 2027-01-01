//go:build linux

package desync

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

// spliceTimeout bounds how long sendFakePrefix waits for the socket to accept
// the fake bytes.
const spliceTimeout = 2 * time.Second

// FakeSupported reports whether the platform has a fake-prefix send path. It
// is true on Linux (including Android) and Windows; the fake mode still falls
// back to the real hello when the send fails at run time.
func FakeSupported() bool { return true }

// sendFakePrefix queues fake as the next bytes of the connection with the TTL
// the caller has already set, then overwrites the same memory with real so the
// kernel's retransmission carries the real bytes.
//
// It maps anonymous pages, fills them with fake, gives them to a pipe with
// vmsplice(SPLICE_F_GIFT) and splices the pipe into the socket, so the kernel
// keeps references to those pages in its send queue instead of a copy. It then
// copies real over the pages and unmaps them; the pages stay alive through the
// socket's references and now hold real bytes. A packet sent with TTL 1 is
// dropped before the server, so the server never acknowledges those sequence
// numbers and the kernel retransmits them, now with the real bytes. This is
// the socket-level technique hufrea/byedpi uses on Linux.
//
// The returned count is how many bytes were queued and already replaced with
// real: the caller writes real[n:] and the rest of the hello itself. A count
// of zero with an error means no sequence space was consumed (the socket
// refused the splice, or the destination is local), so the caller can send the
// whole real hello. A short splice is reported as a success for the bytes it
// queued, with no error.
//
// The caller must have set the low TTL with setTTL before calling and must
// restore the default TTL after it returns; the fake packet has to leave the
// socket while the low TTL is still in effect.
func (o *tcpOps) sendFakePrefix(fake, real []byte) (int, error) {
	if err := o.checkFakeUseful(); err != nil {
		return 0, err
	}
	n := len(fake)
	if n == 0 {
		return 0, errors.New("desync: fake prefix is empty")
	}
	if len(real) < n {
		return 0, fmt.Errorf("desync: fake prefix of %d bytes is longer than the real prefix of %d bytes", n, len(real))
	}

	pages, err := unix.Mmap(-1, 0, n, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return 0, fmt.Errorf("desync: map fake buffer: %w", err)
	}
	defer unix.Munmap(pages)
	copy(pages, fake[:n])

	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
		return 0, fmt.Errorf("desync: create pipe for the fake prefix: %w", err)
	}
	defer unix.Close(pipe[0])
	defer unix.Close(pipe[1])

	iov := []unix.Iovec{{Base: &pages[0], Len: uint64(n)}}
	gifted, err := unix.Vmsplice(pipe[1], iov, unix.SPLICE_F_GIFT)
	if err != nil {
		return 0, fmt.Errorf("desync: give the fake pages to the pipe: %w", err)
	}
	if gifted <= 0 {
		return 0, errors.New("desync: vmsplice queued no bytes")
	}

	raw, err := o.conn.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("desync: control socket: %w", err)
	}
	var spliced int
	var spliceErr error
	if err := raw.Control(func(fd uintptr) {
		spliced, spliceErr = spliceToSocket(int(fd), pipe[0], gifted)
	}); err != nil {
		return 0, fmt.Errorf("desync: control socket: %w", err)
	}
	if spliced > 0 {
		// The socket's send queue references the first spliced pages; put the
		// real bytes there so the retransmission sends them instead.
		copy(pages[:spliced], real[:spliced])
	}
	if spliced == 0 && spliceErr != nil {
		return 0, fmt.Errorf("desync: splice the fake prefix into the socket: %w", spliceErr)
	}
	return spliced, nil
}

// spliceToSocket moves up to want bytes from the pipe rfd into the socket fd,
// waiting for the socket to become writable when it is non-blocking (Go sets
// its sockets non-blocking). It returns how many bytes it moved.
func spliceToSocket(fd, rfd, want int) (int, error) {
	done := 0
	deadline := time.Now().Add(spliceTimeout)
	for done < want {
		m, err := unix.Splice(rfd, nil, fd, nil, want-done, 0)
		if m > 0 {
			done += int(m)
		}
		if err == nil {
			if m == 0 {
				return done, errors.New("splice returned no bytes")
			}
			continue
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EWOULDBLOCK) {
			return done, err
		}
		if werr := waitWritable(fd, deadline); werr != nil {
			return done, werr
		}
	}
	return done, nil
}

// waitWritable polls fd for POLLOUT until deadline, in steps of at most
// 100 ms.
func waitWritable(fd int, deadline time.Time) error {
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return unix.EAGAIN
		}
		ms := int(remaining / time.Millisecond)
		if ms > 100 {
			ms = 100
		}
		if ms < 1 {
			ms = 1
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
		n, err := unix.Poll(fds, ms)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			continue
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return errors.New("socket reported an error while waiting to write")
		}
		return nil
	}
}
