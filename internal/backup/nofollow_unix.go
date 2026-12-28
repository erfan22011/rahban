//go:build unix

package backup

import "syscall"

func noFollowFlag() int {
	return syscall.O_NOFOLLOW
}
