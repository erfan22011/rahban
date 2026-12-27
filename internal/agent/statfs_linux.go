//go:build linux

package agent

import "syscall"

func diskUsagePercent(path string) float64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil || st.Blocks == 0 {
		return 0
	}
	used := float64(st.Blocks - st.Bfree)
	return (used / float64(st.Blocks)) * 100.0
}
