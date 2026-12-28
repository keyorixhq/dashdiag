package drilldown

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// Bounds of the inode walk. Package vars so tests can shrink them; the time
// bound is the drill-down context.
var (
	// maxInodeWalkEntries caps the directory entries one walk visits.
	maxInodeWalkEntries int64 = 6_000_000
	// maxInodeNodes caps the directories kept in the result tree; deeper or
	// later directories are still counted, folded into their nearest kept parent.
	maxInodeNodes int64 = 50_000
	// maxInodeDepth is the deepest directory level kept in the result tree.
	maxInodeDepth = 8
)

const (
	inodeWorkers = 8
	// inodeExactShare is the share of the time budget spent counting hard links
	// exactly before the walk falls back to counting names.
	inodeExactShare = 0.5
	inodeTopRows    = 5
	inodeBatch      = 1024
	inodeDescentMax = 8
)

// Seams for tests.
var (
	identityOf = fileIdentity
	inodeStats = fsInodeCounts
)

type inodeNode struct {
	path     string
	count    int64 // inodes in the subtree, the directory itself included
	own      int64 // non-directory entries directly inside
	partial  bool  // counting stopped early: count is a lower bound
	skipped  bool  // never started: the time or entry limit passed first
	children []*inodeNode
}

type linkKey struct{ dev, ino uint64 }

type inodeWalker struct {
	ctx     context.Context
	rootDev uint64
	checkX  bool
	// exactUntil is when per-file lstat (needed to count a hard link once)
	// stops: a tree too big for the budget is then finished by name only.
	exactUntil time.Time
	approx     atomic.Bool
	sem        chan struct{}
	entries    atomic.Int64
	nodes      atomic.Int64
	denied     atomic.Int64
	failed     atomic.Int64

	mu    sync.Mutex
	links map[linkKey]struct{}
}

func (w *inodeWalker) noteErr(err error) {
	if errors.Is(err, fs.ErrPermission) {
		w.denied.Add(1)
	} else {
		w.failed.Add(1)
	}
}

// scan reads one directory: counts its non-directory entries into n and returns
// the subdirectories to descend into. A hard-linked file is counted once per
// (device, inode). A subdirectory on another device is a mountpoint: counted as
// one entry, not entered (the -x of du).
func (w *inodeWalker) scan(n *inodeNode) []*inodeNode {
	n.count = 1
	f, err := os.Open(n.path)
	if err != nil {
		w.noteErr(err)
		return nil
	}
	defer func() { _ = f.Close() }()
	var subs []*inodeNode
	for {
		if w.ctx.Err() != nil {
			n.partial = true
			return subs
		}
		exact := w.exactUntil.IsZero() || time.Now().Before(w.exactUntil)
		if !exact {
			w.approx.Store(true)
		}
		ents, err := f.ReadDir(inodeBatch)
		for _, e := range ents {
			if w.entries.Add(1) > maxInodeWalkEntries {
				n.partial = true
				return subs
			}
			if e.IsDir() {
				if w.checkX {
					info, ierr := e.Info()
					if ierr != nil {
						n.count++
						continue
					}
					if dev, _, _, ok := identityOf(info); ok && dev != w.rootDev {
						n.count++
						continue
					}
				}
				subs = append(subs, &inodeNode{path: filepath.Join(n.path, e.Name())})
				continue
			}
			if w.countFile(e, exact) {
				n.count++
				n.own++
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				w.noteErr(err)
			}
			return subs
		}
	}
}

// countFile reports whether a non-directory entry is a new inode.
func (w *inodeWalker) countFile(e fs.DirEntry, exact bool) bool {
	if !exact {
		return true
	}
	info, err := e.Info()
	if err != nil {
		return true // vanished mid-scan or unreadable: count the entry we saw
	}
	dev, ino, nlink, ok := identityOf(info)
	if !ok || nlink < 2 {
		return true
	}
	k := linkKey{dev, ino}
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, seen := w.links[k]; seen {
		return false
	}
	w.links[k] = struct{}{}
	return true
}

// walk counts the subtree under n (depth is n's level below the mount).
func (w *inodeWalker) walk(n *inodeNode, depth int) {
	if w.ctx.Err() != nil || w.entries.Load() > maxInodeWalkEntries {
		n.count, n.partial, n.skipped = 1, true, true
		return
	}
	subs := w.scan(n)
	w.adopt(n, subs, depth)
}

// adopt walks the subdirectories of n, a few at a time while worker tokens are
// free and inline otherwise, and folds their counts into n.
func (w *inodeWalker) adopt(n *inodeNode, subs []*inodeNode, depth int) {
	var wg sync.WaitGroup
	for _, c := range subs {
		select {
		case w.sem <- struct{}{}:
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-w.sem }()
				w.walk(c, depth+1)
			}()
		default:
			w.walk(c, depth+1)
		}
	}
	wg.Wait()
	for _, c := range subs {
		n.count += c.count
		n.partial = n.partial || c.partial
		if depth+1 <= maxInodeDepth && w.nodes.Add(1) <= maxInodeNodes {
			n.children = append(n.children, c)
		}
	}
}

// InodeConsumers answers "what is using the inodes" for a filesystem that is
// running out of them: a table by file count with the share of the used inodes,
// descending into the directory that holds most of its parent until one
// directory explains the total. It stays on the filesystem of mount, is bounded
// by ctx and by an entry cap, and never drops a directory it could not finish:
// a count that hit a bound is shown as "more than N".
//
// Own walk rather than `du --inodes -x`: du --inodes is GNU-only (not busybox,
// not macOS), prints one number per path it is asked about (so each level of the
// descent is another full walk) and cannot report "more than"; the own walk
// does one pass, keeps every directory's count, and works the same everywhere.
func InodeConsumers(ctx context.Context, mount string) (*models.Details, error) {
	if mount == "" {
		mount = "/"
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rootInfo, err := os.Lstat(mount)
	if err != nil {
		return nil, err
	}
	used, total, haveStats := inodeStats(mount)
	title := fmt.Sprintf("Directories holding the most inodes under %s", mount)
	if haveStats && total == 0 {
		return sanitizeDetails(&models.Details{
			Type:  "directory_inodes",
			Title: title,
			Note:  "this filesystem does not report a fixed inode count (it allocates inodes dynamically), so there is nothing to run out of",
		}), nil
	}

	w := &inodeWalker{ctx: ctx, links: map[linkKey]struct{}{}, sem: make(chan struct{}, inodeWorkers)}
	w.rootDev, _, _, w.checkX = identityOf(rootInfo)
	if dl, ok := ctx.Deadline(); ok {
		w.exactUntil = time.Now().Add(time.Duration(float64(time.Until(dl)) * inodeExactShare))
	}
	root := &inodeNode{path: mount}
	w.adopt(root, w.scan(root), 0)

	d := buildInodeDetails(root, used, haveStats, title)
	d.Note = joinNotes(d.Note, w.failureNote(root))
	return sanitizeDetails(d), nil
}

func (w *inodeWalker) failureNote(root *inodeNode) string {
	var parts []string
	if root.partial {
		parts = append(parts, "counting stopped at the time or entry limit: \"more than\" counts are lower bounds, and a directory too big to finish is the best suspect")
	}
	skipped := countSkipped(root)
	if skipped > 0 {
		parts = append(parts, fmt.Sprintf("%d director%s not reached before the limit", skipped, pluralIes(skipped)))
	}
	if w.approx.Load() {
		parts = append(parts, "to finish in time, part of the tree was counted by name: a hard-linked file there counts once per name")
	}
	if n := w.denied.Load(); n > 0 {
		s := fmt.Sprintf("%d entr%s could not be read: permission denied", n, pluralIes(int(n)))
		if geteuid() != 0 {
			s += " (run as root for full visibility)"
		}
		parts = append(parts, s)
	}
	if n := w.failed.Load(); n > 0 {
		parts = append(parts, fmt.Sprintf("%d entr%s could not be read (vanished or I/O error)", n, pluralIes(int(n))))
	}
	return strings.Join(parts, "; ")
}

func countSkipped(n *inodeNode) int {
	c := 0
	for _, ch := range n.children {
		if ch.skipped {
			c++
		}
		c += countSkipped(ch)
	}
	return c
}

func joinNotes(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "; " + b
}

// rankInodeChildren orders children for the table: a directory whose count hit a
// bound first (the best suspect), then by count, then by path.
func rankInodeChildren(ch []*inodeNode) []*inodeNode {
	out := make([]*inodeNode, 0, len(ch))
	for _, c := range ch {
		if !c.skipped {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].partial != out[j].partial {
			return out[i].partial
		}
		if out[i].count != out[j].count {
			return out[i].count > out[j].count
		}
		return out[i].path < out[j].path
	})
	return out
}

func buildInodeDetails(root *inodeNode, used uint64, haveStats bool, title string) *models.Details {
	d := &models.Details{
		Type:    "directory_inodes",
		Title:   title,
		Columns: []string{"FILES", "SHARE", "PATH"},
	}
	if !haveStats || used == 0 {
		used = 0
	}
	row := func(n *inodeNode, path string) []string {
		files := fmt.Sprintf("%d", n.count)
		if n.partial {
			files = "more than " + files
		}
		return []string{files, inodeShare(n.count, used, n.partial), path}
	}
	seen := map[*inodeNode]bool{}
	ranked := rankInodeChildren(root.children)
	for i, c := range ranked {
		if i >= inodeTopRows {
			break
		}
		d.Rows = append(d.Rows, row(c, c.path))
		seen[c] = true
	}
	if root.own > 0 && root.own*10 >= root.count {
		d.Rows = append(d.Rows, row(&inodeNode{count: root.own}, strings.TrimRight(root.path, "/")+"/ (files directly in it)"))
	}
	// Descend while one child holds most of its parent.
	n := root
	var culprit *inodeNode
	for step := 0; step < inodeDescentMax; step++ {
		kids := rankInodeChildren(n.children)
		if len(kids) == 0 {
			break
		}
		top := kids[0]
		onlyPartial := top.partial && (len(kids) == 1 || !kids[1].partial)
		if !onlyPartial && 2*top.count < n.count {
			break
		}
		if !seen[top] {
			d.Rows = append(d.Rows, row(top, top.path))
			seen[top] = true
		}
		n, culprit = top, top
	}
	if culprit != nil && used > 0 {
		verb := "holds"
		if culprit.partial {
			verb = "holds at least"
		}
		d.Note = fmt.Sprintf("%s %s %s of the used inodes", culprit.path, verb, inodeShare(culprit.count, used, false))
	}
	return d
}

// inodeShare formats count as a percentage of the used inodes ("-" when the
// used count is unknown).
func inodeShare(count int64, used uint64, partial bool) string {
	if used == 0 || count < 0 {
		return "-"
	}
	pct := float64(count) * 100 / float64(used)
	if pct > 100 {
		pct = 100
	}
	s := fmt.Sprintf("%.0f%%", pct)
	if pct > 0 && pct < 1 {
		s = "<1%"
	}
	if partial {
		s = "more than " + s
	}
	return s
}
