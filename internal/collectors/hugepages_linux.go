//go:build linux

package collectors

import (
	"context"
	"errors"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// HugePagesCollector reads huge page config from /proc/meminfo and THP sysfs.
// No root required — all paths are world-readable.
type HugePagesCollector struct{}

func NewHugePagesCollector() *HugePagesCollector     { return &HugePagesCollector{} }
func (c *HugePagesCollector) Name() string           { return "HugePages" }
func (c *HugePagesCollector) Timeout() time.Duration { return 2 * time.Second }

func (c *HugePagesCollector) Collect(_ context.Context) (interface{}, error) {
	data, err := readFile("/proc/meminfo")
	if err != nil {
		// A read failure must not be indistinguishable from "genuinely no huge
		// pages configured" (Configured==0, THPEnabled==false is also what a
		// successful read of an unconfigured host produces) — and Available:true
		// here was actively backwards, asserting availability off a failed read.
		return &models.HugePagesInfo{StatusReason: "/proc/meminfo unreadable — huge pages status not verified"}, nil //nolint:nilerr // read failure is carried in StatusReason, not the error
	}
	info := parseHugePagesMeminfo(string(data))
	info.Available = true

	// Transparent huge pages — /sys/kernel/mm/transparent_hugepage/enabled
	thpData, err := readFile("/sys/kernel/mm/transparent_hugepage/enabled")
	if err == nil {
		thpStr := strings.TrimSpace(string(thpData))
		// Format: "always [madvise] never" — bracketed value is active
		if strings.Contains(thpStr, "[always]") {
			info.THPEnabled = true
			info.THPMode = "always"
		} else if strings.Contains(thpStr, "[madvise]") {
			info.THPEnabled = true
			info.THPMode = "madvise"
		} else if strings.Contains(thpStr, "[never]") {
			info.THPMode = "never"
		} else {
			// The file read but names no active mode (empty, truncated or
			// garbled). Reporting "never" here would make a host with THP on
			// look healthy, so say the THP setting was not verified.
			info.StatusReason = "THP mode in /sys/kernel/mm/transparent_hugepage/enabled unparseable — THP status not verified"
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		// Absent means a kernel built without THP: nothing to report. Any other
		// failure (permission, I/O error, replay gap) leaves the THP mode
		// unknown, and saying nothing would let a THP-always host read OK.
		info.StatusReason = "/sys/kernel/mm/transparent_hugepage/enabled could not be read (" + readErrClass(err) + ") — THP status not verified"
	}

	return &info, nil
}

// IsHugePagesConfigured returns true when static huge pages are reserved.
func IsHugePagesConfigured() bool {
	data, err := readFile("/proc/meminfo")
	if err != nil {
		return false
	}
	scanner := newLineReader(string(data))
	for scanner.Scan() {
		if strings.HasPrefix(scanner.Text(), "HugePages_Total:") {
			fields := strings.Fields(scanner.Text())
			if len(fields) >= 2 {
				n, _ := strconv.Atoi(fields[1])
				return n > 0
			}
		}
	}
	return false
}

func parseHugePagesMeminfo(content string) models.HugePagesInfo {
	info := models.HugePagesInfo{}
	scanner := newLineReader(content)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		key := strings.TrimSuffix(fields[0], ":")
		val, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}
		switch key {
		case "HugePages_Total":
			info.Configured = val
		case "HugePages_Free":
			info.Free = val
		case "Hugepagesize":
			info.PageSizeKB = val
		}
	}
	info.Used = info.Configured - info.Free
	if info.Configured > 0 && info.PageSizeKB > 0 {
		info.ReservedGB = float64(info.Configured) * float64(info.PageSizeKB) / (1024 * 1024)
	}
	return info
}

// readErrClass names why a read failed, in words a report line can carry without
// repeating the raw error text.
func readErrClass(err error) string {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	case errors.Is(err, source.ErrNotRecorded):
		return "not recorded in the replay bundle"
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	default:
		return "read error"
	}
}
