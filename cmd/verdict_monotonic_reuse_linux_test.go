//go:build linux

package cmd

// FuzzVerdictMonotonic speed: a bundleTree used to be written out in full (about 450 files:
// mkdir, create, write, close, and a RemoveAll at the end of the input) for every render,
// and then read back by source.Load. Profiled, that file churn was most of the per-input cost.
//
// matDir keeps ONE scratch directory for the whole fuzz run and, for each render, rewrites
// only the files whose bytes differ from what the directory already holds (and removes the
// ones the new tree no longer has). The bundle is then built by the unchanged production
// loader, source.Load, which reads every blob eagerly, so the returned *source.Bundle never
// aliases the directory and no state is shared between inputs: the directory is just a cache
// of the last tree written, and the next render re-establishes exactly its own tree in it.
//
// Plain unit tests keep the one-fresh-TempDir-per-render path (bundleTree.bundle); matDir is
// installed only by FuzzVerdictMonotonic and by the tests below, which pin that both paths
// produce the same bundle and that the planted-defect oracles still fire through matDir.

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

type matDir struct {
	mu      sync.Mutex
	dir     string
	written map[string][]byte // rel path -> bytes currently on disk
}

func newMatDir(dir string) *matDir {
	return &matDir{dir: dir, written: map[string][]byte{}}
}

// load makes dir hold exactly bt and loads it with the production loader.
func (m *matDir) load(t testing.TB, bt *bundleTree) *source.Bundle {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	for rel := range m.written {
		if _, keep := bt.m[rel]; keep {
			continue
		}
		if err := os.Remove(filepath.Join(m.dir, filepath.FromSlash(rel))); err != nil && !os.IsNotExist(err) {
			t.Fatalf("tree remove: %v", err)
		}
		delete(m.written, rel)
	}
	for rel, data := range bt.m {
		if prev, ok := m.written[rel]; ok && bytes.Equal(prev, data) {
			continue
		}
		p := filepath.Join(m.dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatalf("tree write: %v", err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatalf("tree write: %v", err)
		}
		m.written[rel] = append([]byte(nil), data...)
	}
	b, err := source.Load(m.dir)
	if err != nil {
		t.Fatalf("tree load: %v", err)
	}
	return b
}

// monoMat, when non-nil, is the matDir monoBundle uses. Set only by FuzzVerdictMonotonic
// (before f.Fuzz) and by tests; nil keeps the fresh-TempDir path.
var monoMat *matDir

// monoBundle is the single place the verdict-monotonic pipeline turns a tree into a bundle.
func monoBundle(t testing.TB, bt *bundleTree) *source.Bundle {
	t.Helper()
	if monoMat != nil {
		return monoMat.load(t, bt)
	}
	return bt.bundle(t)
}

func withMonoMat(t *testing.T, body func()) {
	t.Helper()
	prev := monoMat
	monoMat = newMatDir(t.TempDir())
	defer func() { monoMat = prev }()
	body()
}

// TestMatDirMatchesFreshLoad: through one matDir, trees of different shape (golden, unsynced,
// seam, each knob applied) load to the same bundle as a fresh TempDir load, in an order that
// forces both stale-file removal and in-place overwrite.
func TestMatDirMatchesFreshLoad(t *testing.T) {
	m := newMatDir(t.TempDir())
	knobs := monoKnobs()
	trees := make([]*bundleTree, 0, 4+len(knobs))
	trees = append(trees, goldenTree(t, fxNonroot), goldenTree(t, fxUnsynced), seamTree(t), goldenTree(t, fxNonroot))
	for _, k := range knobs {
		bt := monoTree(t, k)
		k.apply(bt, 1)
		trees = append(trees, bt)
	}
	for i, bt := range trees {
		got, want := m.load(t, bt), bt.bundle(t)
		gi, _ := replayInsights(t, got)
		wi, _ := replayInsights(t, want)
		if !reflect.DeepEqual(gi, wi) {
			t.Fatalf("tree %d: matDir load replays to different insights than a fresh load", i)
		}
		if len(m.written) != len(bt.m) {
			t.Fatalf("tree %d: matDir holds %d files, tree has %d (stale file left behind)", i, len(m.written), len(bt.m))
		}
	}
}

// TestMonoRedProofThroughMatDir: the planted wrong-direction comparison is caught by the pair,
// boundary and fuzz-body oracles when every render goes through matDir, and the green control
// still passes there.
func TestMonoRedProofThroughMatDir(t *testing.T) {
	withMonoMat(t, func() { runMonoRedProof(t) })
}

func replayInsights(t testing.TB, b *source.Bundle) ([]models.Insight, bool) {
	t.Helper()
	_, ins, _ := replayBundle(b, false, true, false, false)
	return ins, true
}
