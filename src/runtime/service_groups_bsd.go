//go:build freebsd || openbsd || netbsd || dragonfly

package runtime

import "golang.org/x/sys/unix"

func setServiceGroups(gid int) error { return unix.Setgroups([]int{gid}) }
