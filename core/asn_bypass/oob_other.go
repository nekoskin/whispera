//go:build !linux && !android && !darwin && !freebsd && !windows

package asn_bypass

import (
	"errors"
	"net"
)

var errOOBUnsupported = errors.New("asn_bypass: MSG_OOB unsupported on this platform")

func sendOOBByte(_ net.Conn, _ byte) error { return errOOBUnsupported }
func setSendBuf(_ net.Conn, _ int) error   { return nil }
