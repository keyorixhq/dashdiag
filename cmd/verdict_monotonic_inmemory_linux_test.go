//go:build linux

package cmd

// FuzzVerdictMonotonic speed: a bundleTree used to be written out in full (about 450 files:
// mkdir, create, write, close, and a RemoveAll at the end of the input) for every render and
// read back by source.Load; that file churn was most of the per-input cost. bundleTree.bundle
// now decodes the tree in memory with source.LoadFiles, which shares its decoder with
// source.Load. The test below pins that the two paths give the same replay.

import (
	"bytes"
	"fmt"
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
// the slow path. Every entry gets its own content and all edits go into one pair of trees,
// so a wrong entry shows in the comparison and the bundles are saved once, not per entry.
func TestSetFileSetCmdFastPathMatchesSlowPath(t *testing.T) {
	for _, fx := range []string{fxNonroot, fxUnsynced} {
		base := goldenTree(t, fx)
		one, two := base.clone(), base.clone()
		fast, slow, n := 0, 0, 0
		edit := func(inPlace, dropAndAdd func(content string)) {
			content := fmt.Sprintf("new content %d\n", n)
			n++
			before := len(one.m)
			inPlace(content)
			if len(one.m) == before {
				fast++
			} else {
				slow++
			}
			dropAndAdd(content)
		}
		for _, e := range base.jsonList("files/index.json") {
			p, _ := e["path"].(string)
			if p == "" {
				continue
			}
			edit(func(c string) { one.setFile(p, []byte(c)) },
				func(c string) { two.dropFile(p); two.setFile(p, []byte(c)) })
		}
		for _, e := range base.jsonList("commands/index.json") {
			var a []string
			for _, x := range e["argv"].([]any) {
				a = append(a, x.(string))
			}
			edit(func(c string) { one.setCmd(a, c) },
				func(c string) { two.dropCmd(a); two.setCmd(a, c) })
		}
		got, want := saveOf(t, one.bundle(t)), saveOf(t, two.bundle(t))
		for rel, data := range want {
			if !bytes.Equal(got[rel], data) {
				t.Errorf("%s: %s differs between the in-place and the drop-and-add path", fx, rel)
			}
		}
		if len(got) != len(want) {
			t.Errorf("%s: %d files in place, %d with drop-and-add", fx, len(got), len(want))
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
