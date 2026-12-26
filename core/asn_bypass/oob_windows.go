//go:build windows

package asn_bypass

import (
	"errors"
	"net"
	"syscall"
	"unsafe"
)

var (
	errOOBUnsupported = errors.New("asn_bypass: MSG_OOB unsupported on this connection")
	ws2_32DLL         = syscall.NewLazyDLL("ws2_32.dll")
	procWSASend       = ws2_32DLL.NewProc("send")
)

const winMsgOOB = 0x1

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

// sendOOBByte transmits a single out-of-band (TCP URG) decoy byte via Winsock2 send(..., MSG_OOB).
func sendOOBByte(conn net.Conn, b byte) error {
	sc := unwrapSyscallConn(conn)
	if sc == nil {
		return errOOBUnsupported
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	buf := [1]byte{b}
	var sendErr error
	ctrlErr := raw.Control(func(fd uintptr) {
		r1, _, e1 := procWSASend.Call(
			fd,
			uintptr(unsafe.Pointer(&buf[0])),
			1,
			uintptr(winMsgOOB),
		)
		if int32(r1) < 0 {
			if e1 != nil && e1 != syscall.Errno(0) {
				sendErr = e1
			} else {
				sendErr = errors.New("ws2_32 send(MSG_OOB) failed")
			}
		}
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	return sendErr
}

// setSendBuf adjusts SO_SNDBUF on the underlying Windows TCP socket.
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
		sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, bytes)
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	return sockErr
}
