//go:build unix

package storage

import "syscall"

// Space returns the size and free space of the filesystem a path is on.
func Space(path string) (total, free uint64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, err
	}
	return st.Blocks * uint64(st.Bsize), st.Bavail * uint64(st.Bsize), nil //nolint:unconvert // field types differ by platform
}
