//go:build !unix

package dnssrv

import "syscall"

func reuse(network, address string, c syscall.RawConn) error { return nil }

func isAddrInUse(err error) bool { return false }
