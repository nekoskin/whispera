//go:build linux || android || darwin || freebsd

package asn_bypass

import (
	"errors"
	"net"
	"syscall"
)

var errOOBUnsupported = errors.New("asn_bypass: MSG_OOB unsupported on this connection")

func unwrapSyscallConn(c net.Conn) syscall.Conn {
	type netConner interface{ NetConn() net.Conn }
	for i := 0; i < 8 && c != nil; i++ {
		if sc, ok := c.(syscall.Conn); ok {
			return sc
		}
		if nc, ok := c.(netConner); ok {
			next := nc.NetConn()
			if next == c {
				break
			}
			c = next
			continue
		}
		break
	}
	return nil
}

// sendOOBByte transmits a single out-of-band (TCP URG) decoy byte using MSG_OOB.
// Standard TLS servers with SO_OOBINLINE=0 drop the urgent byte from normal Read(),
// keeping the TLS ClientHello byte-exact, while naive DPI TCP reassemblers inject
// the decoy byte into their stream buffer and lose TLS framing synchronization.
func sendOOBByte(conn net.Conn, b byte) error {
	sc := unwrapSyscallConn(conn)
	if sc == nil {
		return errOOBUnsupported
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var sendErr error
	ctrlErr := raw.Control(func(fd uintptr) {
		sendErr = syscall.Sendto(int(fd), []byte{b}, syscall.MSG_OOB, nil)
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	return sendErr
}

// setSendBuf adjusts SO_SNDBUF on the underlying TCP socket (clamped to safe bounds).
func setSendBuf(conn net.Conn, bytes int) error {
	sc := unwrapSyscallConn(conn)
	if sc == nil {
		return nil
	}
	if bytes < 2048 {
		bytes = 2048
	}
	if bytes > 262144 {
		bytes = 262144
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	ctrlErr := raw.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, bytes)
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	return sockErr
}
