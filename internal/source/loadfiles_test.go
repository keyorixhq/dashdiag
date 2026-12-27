package source

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// bundleFixtures are the recorded bundles committed to the repo.
var bundleFixtures = []string{
	filepath.Join("..", "..", "fixtures", "replay-fidelity", "debian13-vmware-nonroot.tar.gz"),
	filepath.Join("..", "..", "fixtures", "replay-fidelity", "debian13-vmware-unsynced.tar.gz"),
}

// saveTree saves b to a temp dir and returns the files it wrote, keyed by slash path.
func saveTree(t *testing.T, b *Bundle) (string, map[string][]byte) {
	t.Helper()
	dir := t.TempDir()
	if err := b.Save(dir); err != nil {
		t.Fatalf("save: %v", err)
	}
	tree := map[string][]byte{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		tree[filepath.ToSlash(rel)] = data
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	return dir, tree
}

func cloneTree(tree map[string][]byte) map[string][]byte {
	out := make(map[string][]byte, len(tree))
	for k, v := range tree {
		out[k] = append([]byte{}, v...)
	}
	return out
}

func writeFiles(t *testing.T, tree map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	for rel, data := range tree {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func loadBoth(t *testing.T, tree map[string][]byte) (disk, mem *Bundle, diskErr, memErr error) {
	t.Helper()
	disk, diskErr = Load(writeFiles(t, tree))
	mem, memErr = LoadFiles(tree)
	return disk, mem, diskErr, memErr
}

func setJSON(t *testing.T, tree map[string][]byte, name string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	tree[name] = raw
}

// TestLoadFilesMatchesLoadOnFixtures: every committed bundle fixture decodes to the same
// bundle through Load and LoadFiles.
func TestLoadFilesMatchesLoadOnFixtures(t *testing.T) {
	for _, fx := range bundleFixtures {
		t.Run(filepath.Base(fx), func(t *testing.T) {
			b0, err := LoadTarball(fx)
			if err != nil {
				t.Fatalf("load fixture: %v", err)
			}
			dir, tree := saveTree(t, b0)
			disk, err := Load(dir)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			mem, err := LoadFiles(tree)
			if err != nil {
				t.Fatalf("LoadFiles: %v", err)
			}
			if len(disk.files) == 0 || len(disk.cmds) == 0 {
				t.Fatalf("fixture decoded empty (%d files, %d commands): the comparison would be vacuous", len(disk.files), len(disk.cmds))
			}
			if !reflect.DeepEqual(disk, mem) {
				t.Fatal("LoadFiles decoded a different bundle than Load")
			}
		})
	}
}

// TestLoadFilesMatchesLoadOnFailures: the same bad bundle fails the same way in both.
func TestLoadFilesMatchesLoadOnFailures(t *testing.T) {
	b0, err := LoadTarball(bundleFixtures[0])
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	_, base := saveTree(t, b0)

	firstBlob := func(index string) string {
		var idx []map[string]any
		if err := json.Unmarshal(base[index], &idx); err != nil {
			t.Fatal(err)
		}
		for _, e := range idx {
			for _, k := range []string{"blob", "stdout", "stderr"} {
				if s, _ := e[k].(string); s != "" {
					return s
				}
			}
		}
		t.Fatalf("%s has no blob", index)
		return ""
	}
	// withBlob returns a copy of the tree whose first blob reference in index is replaced.
	withBlob := func(index, blob string) map[string][]byte {
		tree := cloneTree(base)
		var idx []map[string]any
		if err := json.Unmarshal(tree[index], &idx); err != nil {
			t.Fatal(err)
		}
		for _, e := range idx {
			for _, k := range []string{"blob", "stdout", "stderr"} {
				if s, _ := e[k].(string); s != "" {
					e[k] = blob
					setJSON(t, tree, index, idx)
					return tree
				}
			}
		}
		t.Fatalf("%s has no blob", index)
		return nil
	}

	wrongFormat := cloneTree(base)
	var mf map[string]any
	if err := json.Unmarshal(wrongFormat["manifest.json"], &mf); err != nil {
		t.Fatal(err)
	}
	mf["format"] = "not-a-format"
	setJSON(t, wrongFormat, "manifest.json", mf)

	missingFile := cloneTree(base)
	delete(missingFile, firstBlob("files/index.json"))
	missingCmd := cloneTree(base)
	delete(missingCmd, firstBlob("commands/index.json"))
	noManifest := cloneTree(base)
	delete(noManifest, "manifest.json")
	badManifest := cloneTree(base)
	badManifest["manifest.json"] = []byte("{not valid json")
	noFilesIndex := cloneTree(base)
	delete(noFilesIndex, "files/index.json")
	noCmdIndex := cloneTree(base)
	delete(noCmdIndex, "commands/index.json")

	cases := []struct {
		name     string
		tree     map[string][]byte
		notExist bool // the failure is a missing file, not a refusal
	}{
		{"wrong format", wrongFormat, false},
		{"missing file blob", missingFile, true},
		{"missing command blob", missingCmd, true},
		{"file blob path escapes", withBlob("files/index.json", "../outside"), false},
		{"file blob path escapes deep", withBlob("files/index.json", "files/blobs/../../../outside"), false},
		{"command blob path escapes", withBlob("commands/index.json", "../outside"), false},
		{"missing manifest", noManifest, true},
		{"invalid manifest json", badManifest, false},
		{"missing files index", noFilesIndex, true},
		{"missing commands index", noCmdIndex, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			disk, mem, diskErr, memErr := loadBoth(t, c.tree)
			if diskErr == nil || memErr == nil {
				t.Fatalf("both loads must fail: Load=%v LoadFiles=%v", diskErr, memErr)
			}
			if disk != nil || mem != nil {
				t.Fatal("a failed load must return no bundle")
			}
			if errors.Is(diskErr, fs.ErrNotExist) != c.notExist || errors.Is(memErr, fs.ErrNotExist) != c.notExist {
				t.Fatalf("not-exist mismatch (want %v): Load=%v LoadFiles=%v", c.notExist, diskErr, memErr)
			}
			if !c.notExist && c.name != "invalid manifest json" && diskErr.Error() != memErr.Error() {
				t.Fatalf("different failure text:\n Load:      %v\n LoadFiles: %v", diskErr, memErr)
			}
			var de, me *json.SyntaxError
			if errors.As(diskErr, &de) != errors.As(memErr, &me) {
				t.Fatalf("different failure class: Load=%v LoadFiles=%v", diskErr, memErr)
			}
		})
	}
}

// TestLoadFilesOptionalIndexes: the index files older bundles lack stay optional in both.
func TestLoadFilesOptionalIndexes(t *testing.T) {
	b0, err := LoadTarball(bundleFixtures[0])
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	_, base := saveTree(t, b0)
	for _, name := range []string{"globs.json", "dirs.json", "direrrs.json", "links.json", "stats.json", "statfs.json"} {
		for _, mode := range []string{"absent", "invalid"} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				tree := cloneTree(base)
				if mode == "absent" {
					delete(tree, name)
				} else {
					tree[name] = []byte("{not valid json")
				}
				disk, mem, diskErr, memErr := loadBoth(t, tree)
				if diskErr != nil || memErr != nil {
					t.Fatalf("an optional index must not fail the load: Load=%v LoadFiles=%v", diskErr, memErr)
				}
				if !reflect.DeepEqual(disk, mem) {
					t.Fatal("LoadFiles decoded a different bundle than Load")
				}
			})
		}
	}
}

// TestLoadFilesCopiesBytes: a Bundle never aliases the caller's tree, in either direction.
func TestLoadFilesCopiesBytes(t *testing.T) {
	b0, err := LoadTarball(bundleFixtures[0])
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	_, tree := saveTree(t, b0)
	other := cloneTree(tree)
	pristine := cloneTree(tree)

	b, err := LoadFiles(tree)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := LoadFiles(other)
	if err != nil {
		t.Fatal(err)
	}
	flip := func(data []byte) {
		for i := range data {
			data[i] ^= 0xff
		}
	}

	// The caller scribbles over its tree after loading: the bundle must not change.
	for _, data := range tree {
		flip(data)
	}
	if !reflect.DeepEqual(b, ref) {
		t.Fatal("changing the caller's tree after LoadFiles changed the bundle")
	}

	// A collector scribbling over the bytes the bundle holds must not change the tree.
	flipped := 0
	for _, rec := range ref.files {
		flip(rec.data)
		flipped += len(rec.data)
	}
	for _, rec := range ref.cmds {
		flip(rec.res.Stdout)
		flip(rec.res.Stderr)
		flipped += len(rec.res.Stdout) + len(rec.res.Stderr)
	}
	if flipped == 0 {
		t.Fatal("the bundle held no bytes to scribble over: the check would be vacuous")
	}
	if !reflect.DeepEqual(other, pristine) {
		t.Fatal("writing to a loaded bundle changed the caller's tree")
	}
}

// TestLoadMissingManifest and TestLoadInvalidManifest replace the readJSON failure tests:
// the one decoder fails on a file that is absent and on one that is not JSON.
func TestLoadMissingManifest(t *testing.T) {
	t.Parallel()
	if _, err := Load(t.TempDir()); err == nil {
		t.Fatal("Load of a directory without manifest.json should fail")
	}
	if _, err := LoadFiles(map[string][]byte{}); err == nil {
		t.Fatal("LoadFiles of an empty tree should fail")
	}
}

func TestLoadInvalidManifest(t *testing.T) {
	t.Parallel()
	tree := map[string][]byte{"manifest.json": []byte("{not valid json")}
	if _, err := Load(writeFiles(t, tree)); err == nil {
		t.Fatal("Load of an invalid manifest should fail")
	}
	if _, err := LoadFiles(tree); err == nil {
		t.Fatal("LoadFiles of an invalid manifest should fail")
	}
}

// TestLoaderMatchesLoadFiles: a Loader returns the bundle LoadFiles returns, on a cold memo
// and on a warm one, for every fixture.
func TestLoaderMatchesLoadFiles(t *testing.T) {
	for _, fx := range bundleFixtures {
		t.Run(filepath.Base(fx), func(t *testing.T) {
			b0, err := LoadTarball(fx)
			if err != nil {
				t.Fatal(err)
			}
			_, tree := saveTree(t, b0)
			want, err := LoadFiles(tree)
			if err != nil {
				t.Fatal(err)
			}
			var l Loader
			for pass := 0; pass < 3; pass++ {
				got, err := l.Load(tree)
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("pass %d: Loader decoded a different bundle than LoadFiles", pass)
				}
			}
			if len(l.memo) == 0 {
				t.Fatal("nothing was memoised: the warm passes proved nothing")
			}
		})
	}
}

// TestLoaderEditedIndexNotStale: an index edited in place (same address, same length, other
// bytes) or replaced by a new slice is decoded again, never served from the memo.
func TestLoaderEditedIndexNotStale(t *testing.T) {
	b0, err := LoadTarball(bundleFixtures[0])
	if err != nil {
		t.Fatal(err)
	}
	_, tree := saveTree(t, b0)
	var l Loader
	if _, err := l.Load(tree); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"in place", "new slice"} {
		raw := tree["files/index.json"]
		if mode == "in place" {
			// same address, other bytes of the same length: flip one blob digit
			i := bytes.Index(raw, []byte(`"blob"`))
			if i < 0 {
				t.Fatal("no blob in index")
			}
			j := i + bytes.IndexAny(raw[i:], "0123456789")
			raw[j] = '0' + (raw[j]-'0'+1)%10
		} else {
			tree["files/index.json"] = bytes.ReplaceAll(raw, []byte(`"path": "`), []byte(`"path": "X`))
		}
		want, wantErr := LoadFiles(tree)
		got, gotErr := l.Load(tree)
		if (wantErr == nil) != (gotErr == nil) {
			t.Fatalf("%s: LoadFiles err=%v, Loader err=%v", mode, wantErr, gotErr)
		}
		if wantErr == nil && !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: Loader served a stale index", mode)
		}
	}
}

// TestLoaderBundlesShareNothing: changing what one loaded Bundle holds changes neither the
// next Bundle nor the memo.
func TestLoaderBundlesShareNothing(t *testing.T) {
	b0, err := LoadTarball(bundleFixtures[0])
	if err != nil {
		t.Fatal(err)
	}
	_, tree := saveTree(t, b0)
	var l Loader
	first, err := l.Load(tree)
	if err != nil {
		t.Fatal(err)
	}
	pristine, err := LoadFiles(tree)
	if err != nil {
		t.Fatal(err)
	}
	// a replay-like writer: scribble over everything mutable the Bundle holds
	for k := range first.globs {
		first.globs[k] = append(first.globs[k], "scribble")
		if len(first.globs[k]) > 1 {
			first.globs[k][0] = "scribble"
		}
	}
	for k := range first.dirs {
		first.dirs[k] = nil
	}
	first.files = nil
	first.cmds = nil
	first.stats = nil
	second, err := l.Load(tree)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(second, pristine) {
		t.Fatal("a Bundle changed after load leaked into the next load")
	}
}
