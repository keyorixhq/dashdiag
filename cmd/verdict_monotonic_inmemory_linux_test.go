//go:build linux

package cmd

// FuzzVerdictMonotonic speed: a bundleTree used to be written out in full (about 450 files:
// mkdir, create, write, close, and a RemoveAll at the end of the input) for every render and
// read back by source.Load; that file churn was most of the per-input cost. bundleTree.bundle
// now decodes the tree in memory with source.LoadFiles, which shares its decoder with
// source.Load. The test below pins that the two paths give the same replay.

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/source"
)

// TestBundleTreeInMemoryMatchesDisk: trees of different shape (golden, unsynced, seam, each
// knob applied) replay to the same insights through source.LoadFiles as through a TempDir
// written out and read back by source.Load.
func TestBundleTreeInMemoryMatchesDisk(t *testing.T) {
	knobs := monoKnobs()
	trees := make([]*bundleTree, 0, 4+len(knobs))
	trees = append(trees, goldenTree(t, fxNonroot), goldenTree(t, fxUnsynced), seamTree(t), goldenTree(t, fxNonroot))
	for _, k := range knobs {
		bt := monoTree(t, k)
		k.apply(bt, 1)
		trees = append(trees, bt)
	}
	for i, bt := range trees {
		dir := t.TempDir()
		for rel, data := range bt.m {
			p := filepath.Join(dir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatalf("tree write: %v", err)
			}
			if err := os.WriteFile(p, data, 0o600); err != nil {
				t.Fatalf("tree write: %v", err)
			}
		}
		want, err := source.Load(dir)
		if err != nil {
			t.Fatalf("tree %d: disk load: %v", i, err)
		}
		_, gi, _ := replayBundle(bt.bundle(t), false, true, false, false)
		_, wi, _ := replayBundle(want, false, true, false, false)
		if !reflect.DeepEqual(gi, wi) {
			t.Fatalf("tree %d: in-memory load replays to different insights than a disk load", i)
		}
	}
}

// saveOf returns what source.Save writes for b, as a tree.
func saveOf(t *testing.T, b *source.Bundle) map[string][]byte {
	t.Helper()
	dir := t.TempDir()
	if err := b.Save(dir); err != nil {
		t.Fatalf("save: %v", err)
	}
	tree, err := readTree(dir)
	if err != nil {
		t.Fatalf("readTree: %v", err)
	}
	return tree
}

// TestSetFileSetCmdFastPathMatchesSlowPath: replacing a plain success in place (index
// untouched) gives the same bundle as dropping the entry and adding it anew, for every file
// and command entry of both golden hosts; entries that are not plain successes keep taking
// the slow path.
func TestSetFileSetCmdFastPathMatchesSlowPath(t *testing.T) {
	for _, fx := range []string{fxNonroot, fxUnsynced} {
		base := goldenTree(t, fx)
		var paths []string
		for _, e := range base.jsonList("files/index.json") {
			if p, _ := e["path"].(string); p != "" {
				paths = append(paths, p)
			}
		}
		var argvs [][]string
		for _, e := range base.jsonList("commands/index.json") {
			var a []string
			for _, x := range e["argv"].([]any) {
				a = append(a, x.(string))
			}
			argvs = append(argvs, a)
		}
		fast, slow := 0, 0
		for _, p := range paths {
			one, two := base.clone(), base.clone()
			one.setFile(p, []byte("new content\n"))
			two.dropFile(p)
			two.setFile(p, []byte("new content\n"))
			if !reflect.DeepEqual(saveOf(t, one.bundle(t)), saveOf(t, two.bundle(t))) {
				t.Fatalf("%s: setFile(%q) differs between the in-place and the drop-and-add path", fx, p)
			}
			if len(one.m) == len(base.m) {
				fast++
			} else {
				slow++
			}
		}
		for _, a := range argvs {
			one, two := base.clone(), base.clone()
			one.setCmd(a, "new output\n")
			two.dropCmd(a)
			two.setCmd(a, "new output\n")
			if !reflect.DeepEqual(saveOf(t, one.bundle(t)), saveOf(t, two.bundle(t))) {
				t.Fatalf("%s: setCmd(%v) differs between the in-place and the drop-and-add path", fx, a)
			}
			if len(one.m) == len(base.m) {
				fast++
			} else {
				slow++
			}
		}
		if fast == 0 || slow == 0 {
			t.Fatalf("%s: fast=%d slow=%d: both paths must be exercised", fx, fast, slow)
		}
	}
}

// TestLoaderReplayCannotChangeNextInput: replaying a loaded bundle (which writes to the
// process-global source and may touch everything the bundle holds) changes neither the tree
// nor what the next load of the same tree returns, and two renders of one tree are equal.
func TestLoaderReplayCannotChangeNextInput(t *testing.T) {
	bt := goldenTree(t, fxNonroot)
	pristine := bt.clone()
	want := saveOf(t, bt.bundle(t))

	for i := 0; i < 3; i++ {
		b := bt.bundle(t)
		_, first, _ := replayBundle(b, false, true, false, false)
		_, second, _ := replayBundle(bt.bundle(t), false, true, false, false)
		if !reflect.DeepEqual(first, second) {
			t.Fatalf("pass %d: two renders of one tree replay differently", i)
		}
		if got := saveOf(t, bt.bundle(t)); !reflect.DeepEqual(got, want) {
			t.Fatalf("pass %d: a replay changed what the next load of the same tree returns", i)
		}
		if !reflect.DeepEqual(bt.m, pristine.m) {
			t.Fatalf("pass %d: a load or replay changed the tree", i)
		}
	}

	// a tree edited through the fast path, then another input: the first leaves no trace
	other := bt.clone()
	other.setFile("/proc/loadavg", []byte("9.00 9.00 9.00 1/100 1\n"))
	_ = other.bundle(t)
	if got := saveOf(t, bt.bundle(t)); !reflect.DeepEqual(got, want) {
		t.Fatal("an edit of a clone changed the next load of the original tree")
	}
}
