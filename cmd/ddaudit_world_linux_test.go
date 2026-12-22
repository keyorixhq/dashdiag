//go:build linux

package cmd

// Unverified-honesty oracle (DDAUDIT-2), part 3: injecting a fault into a recorded
// bundle. The faulted bundle is replayed by the real *source.Replay, so every
// replay-specific branch in the collectors behaves as it does under `dsd replay`.
// Only what a bundle cannot record (a timeout, an error part-way through a read, a
// failing glob) goes through faultSource instead.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/source"
)

// ddWrapperOnly reports whether a bundle cannot express this fault.
func ddWrapperOnly(kind string, m faultMode) bool {
	return m == modeTimeout || m == modePartError || (kind == "glob" && (m == modeDeny || m == modeIOError))
}

// ddWorld is a golden bundle written to disk once. A cell edits one index file in
// place, loads the bundle, and restores the file.
type ddWorld struct {
	dir string
}

func newDDWorld(t testing.TB, bt *bundleTree) *ddWorld {
	t.Helper()
	dir := t.TempDir()
	for rel, data := range bt.m {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatalf("world write: %v", err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatalf("world write: %v", err)
		}
	}
	return &ddWorld{dir: dir}
}

func (w *ddWorld) load() (*source.Bundle, error) { return source.Load(w.dir) }

func (w *ddWorld) readJSONFile(name string, v any) {
	if raw, err := os.ReadFile(filepath.Join(w.dir, name)); err == nil {
		_ = json.Unmarshal(raw, v)
	}
}

func (w *ddWorld) blob(rel string) []byte {
	b, _ := os.ReadFile(filepath.Join(w.dir, rel))
	return b
}

const ddCellBlob = "files/blobs/zz-ddaudit-cell"

// ddArgv is a command's argv with the end-of-options marker removed, as the bundle keys it.
func ddArgvKey(argv []string) string {
	var p []string
	for _, a := range argv {
		if a != "--" {
			p = append(p, a)
		}
	}
	return strings.Join(p, " ")
}

// bundleWith returns the bundle with in faulted by m, and whether the record exists.
func (w *ddWorld) bundleWith(in inputID, m faultMode) (*source.Bundle, bool) {
	type edit struct {
		name string
		orig []byte
	}
	var undo []edit
	set := func(name string, v any) {
		orig, _ := os.ReadFile(filepath.Join(w.dir, name))
		undo = append(undo, edit{name, orig})
		raw, _ := json.Marshal(v)
		_ = os.WriteFile(filepath.Join(w.dir, name), raw, 0o600)
	}
	defer func() {
		for i := len(undo) - 1; i >= 0; i-- {
			p := filepath.Join(w.dir, undo[i].name)
			if undo[i].orig == nil {
				_ = os.Remove(p)
			} else {
				_ = os.WriteFile(p, undo[i].orig, 0o600)
			}
		}
		_ = os.Remove(filepath.Join(w.dir, ddCellBlob))
		_ = os.Remove(filepath.Join(w.dir, ddCellBlob+".err"))
	}()
	putBlob := func(rel string, data []byte) { _ = os.WriteFile(filepath.Join(w.dir, rel), data, 0o600) }

	// mutated returns the content a data mode leaves in place of orig.
	mutated := func(orig []byte) []byte {
		switch m {
		case modeEmpty:
			return []byte{}
		case modeTruncated:
			return half(orig)
		default:
			return []byte(ddGarbage)
		}
	}
	flag := func(e map[string]any) {
		delete(e, "blob")
		switch m {
		case modeDeny:
			e["perm"] = true
		case modeNotExist:
			e["not_exist"] = true
		default:
			e["err"] = "read: input/output error"
		}
	}

	switch in.Kind {
	case "file", "cached":
		key := in.Key
		if in.Kind == "cached" {
			key = cachedPrefix + key
		}
		var idx []map[string]any
		w.readJSONFile("files/index.json", &idx)
		for _, e := range idx {
			if e["path"] != key {
				continue
			}
			if m == modeEmpty || m == modeTruncated || m == modeGarbage {
				orig, _ := e["blob"].(string)
				putBlob(ddCellBlob, mutated(w.blob(orig)))
				e["blob"] = ddCellBlob
			} else {
				flag(e)
			}
			set("files/index.json", idx)
			return w.loadOrNil()
		}
	case "cmd":
		var idx []map[string]any
		w.readJSONFile("commands/index.json", &idx)
		for _, e := range idx {
			argv, _ := e["argv"].([]any)
			var a []string
			for _, x := range argv {
				a = append(a, x.(string))
			}
			if ddArgvKey(a) != in.Key {
				continue
			}
			ob, _ := e["stdout"].(string)
			delete(e, "stdout")
			delete(e, "stderr")
			switch m {
			case modeToolAbsent:
				e["absent"] = true
				e["exit"] = 0
			case modeDeny:
				putBlob(ddCellBlob+".err", []byte("Permission denied\n"))
				e["stderr"] = ddCellBlob + ".err"
				e["exit"] = 126
			case modeIOError:
				putBlob(ddCellBlob+".err", []byte("Input/output error\n"))
				e["stderr"] = ddCellBlob + ".err"
				e["exit"] = 1
			case modeEmpty:
			default:
				putBlob(ddCellBlob, mutated(w.blob(ob)))
				e["stdout"] = ddCellBlob
			}
			set("commands/index.json", idx)
			return w.loadOrNil()
		}
	case "stat", "statfs", "link":
		name := map[string]string{"stat": "stats.json", "statfs": "statfs.json", "link": "links.json"}[in.Kind]
		var idx []map[string]any
		w.readJSONFile(name, &idx)
		for _, e := range idx {
			if e["path"] != in.Key {
				continue
			}
			switch {
			case in.Kind == "link" && m == modeEmpty:
				e["target"] = ""
			case in.Kind == "link" && m == modeGarbage:
				e["target"] = "\x01garbage"
			default:
				flag(e)
			}
			set(name, idx)
			return w.loadOrNil()
		}
	case "glob":
		g := map[string][]string{}
		w.readJSONFile("globs.json", &g)
		if cur, ok := g[in.Key]; ok {
			switch m {
			case modeEmpty:
				g[in.Key] = []string{}
			case modeTruncated:
				g[in.Key] = cur[:len(cur)/2]
			default:
				g[in.Key] = []string{"/nonexistent/\x01garbage"}
			}
			set("globs.json", g)
			return w.loadOrNil()
		}
	case "dir":
		d := map[string][]string{}
		w.readJSONFile("dirs.json", &d)
		if cur, ok := d[in.Key]; ok {
			switch m {
			case modeEmpty:
				d[in.Key] = []string{}
			case modeTruncated:
				d[in.Key] = cur[:len(cur)/2]
			case modeGarbage:
				d[in.Key] = []string{"\x01garbage"}
			default:
				delete(d, in.Key)
				errs := make([]map[string]any, 0, 1)
				w.readJSONFile("direrrs.json", &errs)
				e := map[string]any{"path": in.Key}
				flag(e)
				set("direrrs.json", append(errs, e))
			}
			set("dirs.json", d)
			return w.loadOrNil()
		}
	}
	return nil, false
}

func (w *ddWorld) loadOrNil() (*source.Bundle, bool) {
	b, err := w.load()
	if err != nil {
		return nil, false
	}
	return b, true
}
