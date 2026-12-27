//go:build linux

package cmd

// DDMONO-1 helper: re-render ONE numeric field of a recorded replay bundle in the worse
// direction (keeping the tool's own text format), replay it through the real pipeline and
// return the verdict. See docs/fuzzing/verdict-monotonic.md for the knob table, the
// severity order and what each oracle does NOT verify.
//
// The bundle is handled as an on-disk TREE (path -> bytes) so that entries can be edited,
// added and REMOVED (source.Bundle has no public delete and no public statfs setter):
// tree -> source.Loader -> replayBundle. The same machinery works for a golden
// tarball and for a synthetic bundle (source.Bundle.Save -> tree).

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// ── severity order ────────────────────────────────────────────────────────────

// Verdict severity ranks. Unverified INFO ("could not look") is rank 1 = "unknown": it is
// deliberately ABOVE clean OK, because a gap must never read as a confident green.
const (
	rankOK      = 0
	rankInfo    = 1 // INFO, including unverified INFO ("unknown")
	rankWarn    = 2
	rankCrit    = 3
	rankUnknown = rankInfo
)

func rankName(r int) string {
	return [...]string{"OK", "INFO/unknown", "WARN", "CRIT"}[r]
}

func levelRank(l string) int {
	switch l {
	case "CRIT":
		return rankCrit
	case "WARN":
		return rankWarn
	case "INFO":
		return rankInfo
	}
	return rankOK
}

func inFamily(check, family string) bool {
	return check == family || strings.HasPrefix(check, family+"/")
}

// familyVerdict is the max severity over every insight of one check family, plus whether
// any of them is an Unverified ("could not look") insight.
func familyVerdict(ins []models.Insight, family string) (rank int, unverified bool) {
	for _, i := range ins {
		if !inFamily(i.Check, family) {
			continue
		}
		if r := levelRank(i.Level); r > rank {
			rank = r
		}
		if i.Unverified {
			unverified = true
		}
	}
	return rank, unverified
}

// overallVerdict is the whole-run severity: max over every insight (what the exit code is
// derived from, before the exit-code mapping saturates WARN/CRIT).
func overallVerdict(ins []models.Insight) int {
	rank := rankOK
	for _, i := range ins {
		if r := levelRank(i.Level); r > rank {
			rank = r
		}
	}
	return rank
}

// ── bundle tree ────────────────────────────────────────────────────────────────

type bundleTree struct {
	m map[string][]byte
	n int // counter for new blob names
}

func (bt *bundleTree) clone() *bundleTree {
	c := &bundleTree{m: make(map[string][]byte, len(bt.m)), n: bt.n}
	for k, v := range bt.m {
		c.m[k] = v // blobs are never mutated in place, only replaced
	}
	return c
}

func treeFromTarball(path string) (*bundleTree, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	bt := &bundleTree{m: map[string][]byte{}}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag != tar.TypeReg || strings.Contains(h.Name, "/._") || strings.HasPrefix(filepath.Base(h.Name), "._") {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, 64<<20))
		if err != nil {
			return nil, err
		}
		bt.m[strings.TrimPrefix(filepath.ToSlash(h.Name), "./")] = data
	}
	return bt, nil
}

func treeFromBundle(dir string, b *source.Bundle) (*bundleTree, error) {
	if err := b.Save(dir); err != nil {
		return nil, err
	}
	bt := &bundleTree{m: map[string][]byte{}}
	defer func() {
		// the synthetic bundle stamps the capture-manifest format; the loader wants the
		// on-disk raw format version.
		var mf map[string]any
		if json.Unmarshal(bt.m["manifest.json"], &mf) == nil {
			mf["format"] = source.FormatVersion
			bt.putJSON("manifest.json", mf)
		}
	}()
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		rel, _ := filepath.Rel(dir, p)
		bt.m[filepath.ToSlash(rel)] = data
		return nil
	})
	return bt, err
}

// monoLoader decodes every tree of the verdict-monotonic pipeline. It remembers the decoded
// index files by their (compared, not assumed) bytes, so a render that left an index alone
// does not parse it again; every Bundle it returns is private to its caller.
var monoLoader source.Loader

// bundle decodes the tree as a loadable source.Bundle, in memory: the tree is the file
// layout source.Save writes, and source.Loader decodes it exactly like source.Load.
func (bt *bundleTree) bundle(t testing.TB) *source.Bundle {
	t.Helper()
	b, err := monoLoader.Load(bt.m)
	if err != nil {
		t.Fatalf("tree load: %v", err)
	}
	return b
}

// listMemo keeps the decoded index lists, so an index a render does not touch is parsed once
// per process. An entry is reused only when the bytes are equal to those it was decoded from.
var listMemo struct {
	sync.Mutex
	m map[*byte]listEntry
}

type listEntry struct {
	raw []byte
	l   []map[string]any
}

// jsonList returns the decoded index list. The slice and every entry map are the caller's
// own (entries are copied one level deep; their values are scalars or read-only argv lists).
func (bt *bundleTree) jsonList(name string) []map[string]any {
	raw, ok := bt.m[name]
	if !ok || len(raw) == 0 {
		return nil
	}
	listMemo.Lock()
	e, hit := listMemo.m[&raw[0]]
	listMemo.Unlock()
	if !hit || !bytes.Equal(e.raw, raw) {
		var l []map[string]any
		_ = json.Unmarshal(raw, &l)
		e = listEntry{raw: bytes.Clone(raw), l: l}
		listMemo.Lock()
		if listMemo.m == nil || len(listMemo.m) >= 256 {
			listMemo.m = map[*byte]listEntry{}
		}
		listMemo.m[&raw[0]] = e
		listMemo.Unlock()
	}
	if e.l == nil {
		return nil
	}
	out := make([]map[string]any, len(e.l))
	for i, m := range e.l {
		out[i] = maps.Clone(m)
	}
	return out
}

// ownBlob returns the blob name of an entry that is a plain success (no error, no absence,
// exit 0, no stderr), so new content can replace the blob and the index stays untouched.
func ownBlob(e map[string]any, key string) string {
	for _, k := range []string{"not_exist", "perm", "err", "absent", "stderr"} {
		if v, ok := e[k]; ok && v != nil && v != false && v != "" {
			return ""
		}
	}
	if x, ok := e["exit"].(float64); ok && x != 0 {
		return ""
	}
	b, _ := e[key].(string)
	return b
}

// soleOwner reports whether no entry of idx other than the one at skip names blob under key.
func soleOwner(idx []map[string]any, skip int, key, blob string) bool {
	for i, e := range idx {
		if i == skip {
			continue
		}
		for _, k := range []string{key, "stderr"} {
			if b, _ := e[k].(string); b == blob {
				return false
			}
		}
	}
	return true
}

func (bt *bundleTree) putJSON(name string, v any) {
	raw, _ := json.MarshalIndent(v, "", "  ")
	bt.m[name] = raw
}

func (bt *bundleTree) newBlob(dir, ext string, data []byte) string {
	bt.n++
	name := fmt.Sprintf("%s/blobs/zz%05d%s", dir, bt.n, ext)
	bt.m[name] = data
	return name
}

const cachedPrefix = "\x00cached\x00"

// setFile replaces (or adds) one recorded file read with the given bytes.
func (bt *bundleTree) setFile(path string, data []byte) {
	idx := bt.jsonList("files/index.json")
	out := idx[:0:0]
	for i, e := range idx {
		if e["path"] == path {
			// A plain success keeps its entry: only the blob changes, the index stays as it is.
			if b := ownBlob(e, "blob"); b != "" && soleOwner(idx, i, "blob", b) {
				bt.m[b] = data
				return
			}
			continue
		}
		out = append(out, e)
	}
	out = append(out, map[string]any{"path": path, "blob": bt.newBlob("files", "", data)})
	bt.putJSON("files/index.json", out)
}

func (bt *bundleTree) setCached(key string, data []byte) { bt.setFile(cachedPrefix+key, data) }

// readFile returns a recorded file's bytes (nil, false when not recorded as a success).
func (bt *bundleTree) readFile(path string) ([]byte, bool) {
	for _, e := range bt.jsonList("files/index.json") {
		if e["path"] == path {
			if blob, _ := e["blob"].(string); blob != "" {
				d, ok := bt.m[blob]
				return d, ok
			}
		}
	}
	return nil, false
}

// dropFile removes one recorded file read, so the replay reports ErrNotRecorded for it.
func (bt *bundleTree) dropFile(path string) bool {
	idx := bt.jsonList("files/index.json")
	out := idx[:0:0]
	dropped := false
	for _, e := range idx {
		if e["path"] == path {
			dropped = true
			continue
		}
		out = append(out, e)
	}
	bt.putJSON("files/index.json", out)
	return dropped
}

func argvEq(a any, want []string) bool {
	l, ok := a.([]any)
	if !ok || len(l) != len(want) {
		return false
	}
	for i := range l {
		if s, _ := l[i].(string); s != want[i] {
			return false
		}
	}
	return true
}

func (bt *bundleTree) setCmd(argv []string, stdout string) {
	idx := bt.jsonList("commands/index.json")
	out := idx[:0:0]
	for i, e := range idx {
		if argvEq(e["argv"], argv) {
			if b := ownBlob(e, "stdout"); b != "" && soleOwner(idx, i, "stdout", b) {
				bt.m[b] = []byte(stdout)
				return
			}
			continue
		}
		out = append(out, e)
	}
	out = append(out, map[string]any{"argv": argv, "stdout": bt.newBlob("commands", ".out", []byte(stdout)), "exit": 0})
	bt.putJSON("commands/index.json", out)
}

func (bt *bundleTree) readCmd(argv []string) (string, bool) {
	for _, e := range bt.jsonList("commands/index.json") {
		if argvEq(e["argv"], argv) {
			blob, _ := e["stdout"].(string)
			d, ok := bt.m[blob]
			if blob == "" {
				return "", true // recorded with empty stdout
			}
			return string(d), ok
		}
	}
	return "", false
}

func (bt *bundleTree) dropCmd(argv []string) bool {
	idx := bt.jsonList("commands/index.json")
	out := idx[:0:0]
	dropped := false
	for _, e := range idx {
		if argvEq(e["argv"], argv) {
			dropped = true
			continue
		}
		out = append(out, e)
	}
	bt.putJSON("commands/index.json", out)
	return dropped
}

func (bt *bundleTree) setGlob(pattern string, matches []string) {
	g := map[string]any{}
	_ = json.Unmarshal(bt.m["globs.json"], &g)
	g[pattern] = matches
	bt.putJSON("globs.json", g)
}

// editStatfs rewrites the recorded Statfs of one path (a missing path is added).
func (bt *bundleTree) editStatfs(path string, edit func(*source.StatfsInfo)) bool {
	var l []struct {
		Path string            `json:"path"`
		Info source.StatfsInfo `json:"info"`
	}
	_ = json.Unmarshal(bt.m["statfs.json"], &l)
	found := false
	for i := range l {
		if l[i].Path == path {
			edit(&l[i].Info)
			found = true
		}
	}
	bt.putJSON("statfs.json", l)
	return found
}

func (bt *bundleTree) dropStatfs(path string) bool {
	var l []map[string]any
	_ = json.Unmarshal(bt.m["statfs.json"], &l)
	out := l[:0:0]
	dropped := false
	for _, e := range l {
		if e["path"] == path {
			dropped = true
			continue
		}
		out = append(out, e)
	}
	bt.putJSON("statfs.json", out)
	return dropped
}

// ── fixtures ───────────────────────────────────────────────────────────────────

const (
	fxNonroot  = "../fixtures/replay-fidelity/debian13-vmware-nonroot.tar.gz"
	fxUnsynced = "../fixtures/replay-fidelity/debian13-vmware-unsynced.tar.gz"
)

var (
	fxMu    sync.Mutex
	fxCache = map[string]*bundleTree{}
)

// goldenTree returns a private copy of a golden fixture's tree.
func goldenTree(t testing.TB, path string) *bundleTree {
	t.Helper()
	fxMu.Lock()
	defer fxMu.Unlock()
	bt, ok := fxCache[path]
	if !ok {
		var err error
		if bt, err = treeFromTarball(path); err != nil {
			t.Fatalf("fixture %s: %v", path, err)
		}
		fxCache[path] = bt
	}
	return bt.clone()
}

// seamTree is the synthetic seam bundle of the verdict-flip fuzzer (dnf / thermal / EDAC /
// meminfo / loadavg / smartctl) turned into a tree. Used for inputs the golden VM fixtures
// never recorded (pending security updates, SMART media errors, ECC counters).
func seamTree(t testing.TB) *bundleTree {
	t.Helper()
	fxMu.Lock()
	defer fxMu.Unlock()
	bt, ok := fxCache["seam"]
	if !ok {
		var err error
		if bt, err = treeFromBundle(t.TempDir(), buildBundleFrom(seamDefaults())); err != nil {
			t.Fatalf("seam tree: %v", err)
		}
		fxCache["seam"] = bt
	}
	return bt.clone()
}

// ── replay + verdict ───────────────────────────────────────────────────────────

// monoReplay replays a tree through the production pipeline (replayBundle: every
// collector over a source.Replay, then analysis) and returns the insights. It is a
// variable so the red proof can substitute a pipeline with a planted defect.
var monoReplay = func(t testing.TB, bt *bundleTree) []models.Insight {
	t.Helper()
	b := bt.bundle(t)
	_, ins, _ := replayBundle(b, false, true, false, false)
	return ins
}

// hostCPUs is the CPU count the load collector divides by on replay (runtime.NumCPU of the
// REPLAYING machine, not the captured one; collectors/cpu.go hostNumCPU). The load knob
// scales relative to it so the rendered load ratio is host independent.
func hostCPUs() float64 { return float64(runtime.NumCPU()) }

func fmtKB(n float64) string { return fmt.Sprintf("%d", int64(math.Floor(n))) }

// replaceLine rewrites the first line of text that begins with prefix.
func replaceLine(text, prefix, newLine string) (string, bool) {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, prefix) {
			lines[i] = newLine
			return strings.Join(lines, "\n"), true
		}
	}
	return text, false
}

// setStat records an existing directory at path (render prerequisite: the golden VM
// fixtures predate the source-routed systemd gate and never recorded /run/systemd/system).
func (bt *bundleTree) setStat(path string) {
	var l []map[string]any
	_ = json.Unmarshal(bt.m["stats.json"], &l)
	out := l[:0:0]
	for _, e := range l {
		if e["path"] != path {
			out = append(out, e)
		}
	}
	out = append(out, map[string]any{"path": path, "meta": map[string]any{
		"size": 0, "mode": 2147484141, "is_dir": true, "mod_time": "2026-06-28T09:27:12Z"}})
	bt.putJSON("stats.json", out)
}

// dropGlob removes a recorded glob, so the replay reports ErrNotRecorded for it (as opposed
// to setGlob(pattern, nil), which records "matched nothing").
func (bt *bundleTree) dropGlob(pattern string) bool {
	g := map[string]any{}
	_ = json.Unmarshal(bt.m["globs.json"], &g)
	_, ok := g[pattern]
	delete(g, pattern)
	bt.putJSON("globs.json", g)
	return ok
}
