package drilldown

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// LargestDirs returns the top 8 largest immediate subdirectories under mount.
func LargestDirs(ctx context.Context, mount string) (*models.Details, error) {
	if mount == "" {
		mount = "/"
	}

	// Use du on each immediate child (files + directories) so that large files
	// at the mount root are visible, not just subdirectories.
	children, err := os.ReadDir(mount)
	if err != nil {
		d, err := largestDirsFallback(ctx, mount)
		return sanitizeDetails(d), err
	}

	type entry struct {
		size string
		path string
		// raw value for sorting (parse human size)
		rawKB int64
	}
	// Each child gets its own result slot so the du runs can go in parallel: one
	// huge child must not eat the whole drill-down budget and make every child
	// after it look unmeasurable.
	type slot struct {
		e     entry
		state int
	}
	slots := make([]slot, len(children))
	sem := make(chan struct{}, duParallel)
	var wg sync.WaitGroup
	for i, child := range children {
		full := filepath.Join(mount, child.Name())
		slots[i].e.path = full
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			slots[i].state = duNotReached
			continue
		}
		wg.Add(1)
		go func(i int, full string) {
			defer wg.Done()
			defer func() { <-sem }()
			size, state := duChild(ctx, full)
			slots[i].state = state
			if state == duOK {
				slots[i].e.size = size
				slots[i].e.rawKB = parseDuSize(size)
			}
		}(i, full)
	}
	wg.Wait()

	var entries []entry
	var timedOut []string
	notReached, denied, failed := 0, 0, 0
	for _, s := range slots {
		switch s.state {
		case duOK:
			entries = append(entries, s.e)
		case duTimedOut:
			timedOut = append(timedOut, s.e.path)
		case duNotReached:
			notReached++
		case duDenied:
			denied++
		case duFailed:
			failed++
		}
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].rawKB > entries[j].rawKB })
	if len(entries) > 8 {
		entries = entries[:8]
	}
	sort.Strings(timedOut)

	// A child du could not finish in the time limit is the likeliest big
	// consumer, so it leads the table instead of vanishing into a count.
	rows := make([][]string, 0, len(timedOut)+len(entries))
	for _, p := range timedOut {
		rows = append(rows, []string{"unknown", p + " — too big to measure in the time limit"})
	}
	for _, e := range entries {
		rows = append(rows, []string{e.size, e.path})
	}

	d := &models.Details{
		Type:    "directory_sizes",
		Title:   fmt.Sprintf("Largest directories under %s", mount),
		Columns: []string{"SIZE", "PATH"},
		Rows:    rows,
	}
	d.Note = measureNote(denied, failed, notReached)
	// Filenames are attacker-writable by any local user who can create a file
	// under the drilled-down mount and can embed control/ANSI-escape bytes
	// (up to 255 bytes on Linux) — strip them before the path reaches the
	// rendered table.
	return sanitizeDetails(d), nil
}

// Outcome of one du child in LargestDirs.
const (
	duOK         = iota
	duTimedOut   // du started and was cut off by the time limit
	duNotReached // the time limit passed before du could start
	duDenied
	duFailed
	duSkipped // du succeeded with empty output: dropped silently
)

// duParallel is how many du children LargestDirs runs at once.
const duParallel = 4

// geteuid is os.Geteuid as a package var so a test can act as root or not.
var geteuid = os.Geteuid

// duChild runs du on one child and returns its human size and outcome.
func duChild(ctx context.Context, full string) (string, int) {
	if ctx.Err() != nil {
		return "", duNotReached
	}
	// -x: do not cross filesystem boundaries. Without it, a child that is a
	// separate mount (e.g. /mnt on a host where /mnt/data is a different disk)
	// reports the entire remote filesystem's size instead of its mountpoint
	// overhead, making it appear as a giant consumer of the scanned filesystem.
	// "--": full is mount joined with a directory entry name; keep it an operand.
	out, err := runCmd(ctx, "du", "-xsh", "--", full)
	if err != nil {
		return "", classifyDuFailure(ctx, full)
	}
	fields := strings.Fields(out)
	if len(fields) < 1 {
		return "", duSkipped
	}
	return fields[0], duOK
}

// classifyDuFailure says why du failed for one child: the time limit, a
// permission problem, or something else (vanished, not a directory).
func classifyDuFailure(ctx context.Context, full string) int {
	if ctx.Err() != nil {
		return duTimedOut
	}
	if _, err := os.ReadDir(full); err != nil && errors.Is(err, fs.ErrPermission) {
		return duDenied
	}
	return duFailed
}

// measureNote words what could not be measured, by real cause. The "run as
// root" hint belongs to permission-denied only, and only when not already root.
func measureNote(denied, failed, notReached int) string {
	var parts []string
	if denied > 0 {
		s := fmt.Sprintf("%d entr%s could not be measured: permission denied", denied, pluralIes(denied))
		if geteuid() != 0 {
			s += " (run as root for full visibility)"
		}
		parts = append(parts, s)
	}
	if failed > 0 {
		parts = append(parts, fmt.Sprintf("%d entr%s could not be measured: unreadable or vanished during the scan", failed, pluralIes(failed)))
	}
	if notReached > 0 {
		parts = append(parts, fmt.Sprintf("%d entr%s not measured: the time limit passed first", notReached, pluralIes(notReached)))
	}
	return strings.Join(parts, "; ")
}

func pluralIes(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

// parseDuSize converts du human-readable size to approximate KB for sorting.
func parseDuSize(s string) int64 {
	if len(s) == 0 {
		return 0
	}
	suffix := s[len(s)-1]
	numStr := s[:len(s)-1]
	var v float64
	_, _ = fmt.Sscanf(numStr, "%f", &v)
	// du -h emits IEC (1024-based) units; scale everything to bytes with base
	// 1024. Used only for sort ordering, but the right base keeps cross-unit
	// comparisons exact (the old base-1000 mix could misorder near boundaries).
	switch suffix {
	case 'T', 't':
		return int64(v * 1024 * 1024 * 1024 * 1024)
	case 'G', 'g':
		return int64(v * 1024 * 1024 * 1024)
	case 'M', 'm':
		return int64(v * 1024 * 1024)
	case 'K', 'k':
		return int64(v * 1024)
	default:
		return int64(v)
	}
}

func largestDirsFallback(ctx context.Context, mount string) (*models.Details, error) {
	entries, err := os.ReadDir(mount)
	if err != nil {
		return nil, err
	}

	type entry struct {
		path  string
		bytes int64
	}
	var dirs []entry
	for _, e := range entries {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		full := filepath.Join(mount, e.Name())
		size, _ := dirSize(ctx, full)
		dirs = append(dirs, entry{path: full, bytes: size})
	}
	sort.Slice(dirs, func(i, j int) bool { return dirs[i].bytes > dirs[j].bytes })
	if len(dirs) > 8 {
		dirs = dirs[:8]
	}

	rows := make([][]string, 0, len(dirs))
	for _, d := range dirs {
		rows = append(rows, []string{formatBytes(d.bytes), d.path})
	}
	return &models.Details{
		Type:    "directory_sizes",
		Title:   fmt.Sprintf("Largest directories under %s", mount),
		Columns: []string{"SIZE", "PATH"},
		Rows:    rows,
	}, nil
}

// maxDirSizeWalkEntries bounds how many directory entries a single dirSize
// walk will visit before giving up and returning whatever total it has
// accumulated so far. Without this cap, one pathologically large or deep
// directory (e.g. a maildir with millions of tiny files) can make a single
// WalkDir call run far longer than the caller's drilldown budget. Set well
// below the fsaccess.go maxCappedDirEntries (200_000) precedent because this
// cap bounds wall-clock work against a multi-second drilldown budget, not
// just memory — a lower ceiling keeps worst-case walk time reasonable even
// on slow storage.
const maxDirSizeWalkEntries = 20_000

// maxDirSizeWalkBytes is a companion cap to maxDirSizeWalkEntries for the
// opposite shape of pathological directory: comparatively few but enormous
// files, where the entry-count cap alone would never trip.
const maxDirSizeWalkBytes = 1 << 40 // 1TiB

// dirSize walks path and sums file sizes, bounded by ctx. filepath.WalkDir
// itself has no context awareness and cannot be interrupted once it starts,
// so the walk runs in its own goroutine and dirSize selects on ctx.Done()
// vs. the walk's result — the same non-blocking shape documented in
// CLAUDE.md for NFS stale-mount detection. If ctx fires first, dirSize
// returns immediately with ctx.Err(); the goroutine is not joined but is
// left to finish (or hit maxDirSizeWalkEntries/maxDirSizeWalkBytes and exit)
// on its own — it never panics or blocks forever, so it doesn't leak.
func dirSize(ctx context.Context, path string) (int64, error) {
	// An already-expired ctx must always report its error: the select below picks
	// at random when the walk also finishes first, so a small tree would
	// sometimes return success on a dead context.
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	type result struct {
		total int64
		err   error
	}
	ch := make(chan result, 1)

	go func() {
		var total int64
		var visited int64
		err := filepath.WalkDir(path, func(_ string, d os.DirEntry, err error) error {
			if err != nil {
				return nil //nolint:nilerr // best-effort lower bound: an entry that vanished or denies access contributes 0, like the entry/byte caps below; the result is a ranking hint (TestDirSize_NonexistentPath pins this)
			}
			visited++
			if visited > maxDirSizeWalkEntries || total > maxDirSizeWalkBytes {
				return filepath.SkipAll
			}
			if !d.IsDir() {
				info, err := d.Info()
				if err == nil {
					total += info.Size()
				}
			}
			return nil
		})
		ch <- result{total: total, err: err}
	}()

	select {
	case r := <-ch:
		return r.total, r.err
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}
