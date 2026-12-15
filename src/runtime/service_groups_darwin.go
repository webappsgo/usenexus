//go:build darwin

package runtime

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

func setServiceGroups(gid int) error {
	groups := []uint32{uint32(gid)}
	_, _, errno := unix.Syscall(unix.SYS_SETGROUPS, uintptr(len(groups)), uintptr(unsafe.Pointer(&groups[0])), 0)
	runtime.KeepAlive(groups)
	if errno != 0 {
		return errno
	}
	return nil
}
