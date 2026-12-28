//go:build unix

package drilldown

import (
	"io/fs"
	"syscall"
)

// fileIdentity returns the device, inode number and hard-link count of a
// Lstat/DirEntry.Info result.
func fileIdentity(info fs.FileInfo) (dev, ino, nlink uint64, ok bool) {
	st, isStat := info.Sys().(*syscall.Stat_t)
	if !isStat {
		return 0, 0, 0, false
	}
	return uint64(st.Dev), uint64(st.Ino), uint64(st.Nlink), true //nolint:unconvert,gosec // field widths differ per OS
}

// fsInodeCounts returns the used and total inode counts of the filesystem that
// holds path. total is 0 for a filesystem that allocates inodes dynamically
// (btrfs reports none).
func fsInodeCounts(path string) (used, total uint64, ok bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, false
	}
	total = uint64(st.Files) //nolint:unconvert,gosec // field widths differ per OS
	free := uint64(st.Ffree) //nolint:unconvert,gosec
	if free > total {
		free = total
	}
	return total - free, total, true
}
