//go:build !unix

package processor

import "syscall"

func isPeerDisconnected(_ syscall.Conn) bool {
	return false
}
