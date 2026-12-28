//go:build !unix

package drilldown

import "io/fs"

func fileIdentity(fs.FileInfo) (dev, ino, nlink uint64, ok bool) { return 0, 0, 0, false }

func fsInodeCounts(string) (used, total uint64, ok bool) { return 0, 0, false }
