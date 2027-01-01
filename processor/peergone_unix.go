//go:build unix

package processor

import (
	"errors"
	"syscall"
)

// isPeerDisconnected reports whether the underlying TCP peer has already closed or reset the
// connection using a non-blocking MSG_PEEK read so long progressive tarpit waits can immediately
// release their delay slot when an impatient scanner hangs up.
func isPeerDisconnected(c syscall.Conn) bool {
	if c == nil {
		return false
	}
	rawConn, err := c.SyscallConn()
	if err != nil {
		return false
	}
	disconnected := false
	var peek [1]byte
	_ = rawConn.Read(func(fd uintptr) bool {
		n, _, recvErr := syscall.Recvfrom(int(fd), peek[:], syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
		if n == 0 && recvErr == nil {
			disconnected = true
		} else if errors.Is(recvErr, syscall.ECONNRESET) || errors.Is(recvErr, syscall.EPIPE) || errors.Is(recvErr, syscall.ENOTCONN) {
			disconnected = true
		}
		return true
	})
	return disconnected
}
