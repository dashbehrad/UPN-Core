// Package desync implements UPN 2.0's Desync connection mode: a DPI-bypass
// layer that changes how the TLS ClientHello of a plain outbound TCP
// connection is put on the wire.
//
// The package works on ordinary TCP sockets. It writes the ClientHello in
// pieces, changes the TTL of the socket for chosen pieces and, on Linux and
// Windows, sends a fake ClientHello in place of the first piece with a low
// TTL before restoring the real bytes. No root rights, driver, raw socket,
// packet capture library or TUN device is needed here; the user-space TCP/IP
// stack that feeds these connections from the TUN device on Windows and
// Android is a later phase, and only has to call this package's Dialer.
//
// The modes (Config.Mode) are:
//
//	off       write the ClientHello untouched
//	split     cut the ClientHello into segments and write each one separately
//	disorder  like split, but every other segment is written with TTL 1 and
//	          the default TTL is restored right after, so the kernel
//	          retransmits those segments after the later ones have arrived
//	fake      a ByeDPI-style fake ClientHello: the first segment is sent with
//	          a low TTL in place of the real one, the real bytes are restored
//	          into the same memory, and the rest of the hello follows
//	auto      fake when the platform fake path is available and works,
//	          otherwise disorder with the configured split mode
//
// Config.SplitMode chooses where the ClientHello is cut: at every byte of the
// SNI host name (sni), at random points (random), in fixed chunks (chunk or
// chunk:N), after the first two bytes (first-byte), or not at all (none).
//
// The methods are informed by two projects: xvzc/spoofdpi (Apache-2.0), whose
// cut planning and padded fake ClientHello this package follows, and
// hufrea/byedpi (MIT), whose socket-level fake and disorder technique the
// Linux and Windows senders re-implement. The code here was written for
// UPN-Core and shares no code with either project.
package desync
