//go:build linux

package servervpn

import (
	"encoding/binary"
	"io"
)

type fakeTun struct {
	deliver chan []byte
	written chan []byte
}

func newFakeTun() *fakeTun {
	return &fakeTun{
		deliver: make(chan []byte, 8),
		written: make(chan []byte, 8),
	}
}

func (f *fakeTun) Read(p []byte) (int, error) {
	pkt, ok := <-f.deliver
	if !ok {
		return 0, io.EOF
	}
	return copy(p, pkt), nil
}

func (f *fakeTun) Write(p []byte) (int, error) {
	cp := make([]byte, len(p))
	copy(cp, p)
	f.written <- cp
	return len(p), nil
}

func (f *fakeTun) Close() error {
	return nil
}

func ipv4Packet(src, dst [4]byte) []byte {
	pkt := make([]byte, 28)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	return pkt
}
