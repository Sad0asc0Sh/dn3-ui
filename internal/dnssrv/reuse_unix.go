//go:build unix

package dnssrv

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

// reuse lets the listener share port 53 with systemd-resolved's stub on 127.0.0.53.
func reuse(network, address string, c syscall.RawConn) error {
	var err error
	c.Control(func(fd uintptr) {
		err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	})
	return err
}

func isAddrInUse(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE)
}
