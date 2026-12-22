package source

// Release-compatibility guards for the bundle PARSER (DDCOMPAT-1).
//
//   - TestCompatBundleShape loads every committed bundle listed in
//     testdata/compat/MANIFEST.tsv and compares a structural fingerprint (record
//     counts per table + manifest header) with testdata/compat/SHAPE.tsv. A
//     parser change that drops, renames or mis-reads a table for an old bundle
//     changes the fingerprint and fails here, before any collector runs.
//   - TestCompatForwardUnknownFields injects unknown extra fields, an unknown
//     extra recorded command and an unknown extra file into every committed
//     bundle and requires that it still loads, with the original records intact.
//
// WHAT THESE DO NOT VERIFY: they say nothing about collector verdicts (see
// cmd/compat_replay_test.go) nor about bundles from releases that are not
// committed. The shape file is generated from HEAD (COMPAT_UPDATE_SHAPE=1), so
// it pins "no change since it was written", not "equal to what the old release
// parsed".

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func compatRoot() string { return filepath.Join("..", "..") }

// compatManifestPaths returns the bundle paths (repo-relative) in MANIFEST.tsv.
func compatManifestPaths(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(compatRoot(), "testdata", "compat", "MANIFEST.tsv"))
	if err != nil {
		t.Fatalf("read MANIFEST.tsv: %v", err)
	}
	var out []string
	for i, ln := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		if i == 0 || strings.TrimSpace(ln) == "" {
			continue
		}
		out = append(out, strings.Split(ln, "\t")[0])
	}
	if len(out) == 0 {
		t.Fatal("MANIFEST.tsv lists no bundles")
	}
	return out
}

func compatShape(b *Bundle) string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	m := b.Manifest
	return fmt.Sprintf("format=%s\tgoos=%s\tdistro=%s\tinit=%s\tfiles=%d\tglobs=%d\tdirs=%d\tdirerrs=%d\tcmds=%d\tlinks=%d\tstats=%d\tstatfs=%d",
		m.Format, m.GOOS, m.DistroID, m.InitSystem,
		len(b.files), len(b.globs), len(b.dirs), len(b.dirErrs), len(b.cmds), len(b.links), len(b.stats), len(b.statfss))
}

func TestCompatBundleShape(t *testing.T) {
	shapePath := filepath.Join(compatRoot(), "testdata", "compat", "SHAPE.tsv")
	got := map[string]string{}
	paths := compatManifestPaths(t)
	order := make([]string, 0, len(paths))
	for _, p := range paths {
		b, err := LoadTarball(filepath.Join(compatRoot(), p))
		if err != nil {
			t.Fatalf("load %s: %v", p, err)
		}
		got[p] = compatShape(b)
		order = append(order, p)
	}
	if os.Getenv("COMPAT_UPDATE_SHAPE") == "1" {
		var sb strings.Builder
		for _, p := range order {
			sb.WriteString(p + "\t" + got[p] + "\n")
		}
		if err := os.WriteFile(shapePath, []byte(sb.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	raw, err := os.ReadFile(shapePath)
	if err != nil {
		t.Fatalf("read SHAPE.tsv (regenerate with COMPAT_UPDATE_SHAPE=1): %v", err)
	}
	want := map[string]string{}
	for _, ln := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		if ln == "" {
			continue
		}
		p, rest, _ := strings.Cut(ln, "\t")
		want[p] = rest
	}
	for _, p := range order {
		if want[p] == "" {
			t.Errorf("%s: no entry in SHAPE.tsv", p)
		} else if want[p] != got[p] {
			t.Errorf("%s: bundle shape changed\n  want %s\n  got  %s", p, want[p], got[p])
		}
	}
}

// compatInjectUnknown copies a bundle tarball, adding unknown fields to the
// manifest and every index entry, one unknown recorded command and one unknown
// file. It returns the new tarball bytes.
func compatInjectUnknown(t *testing.T, src string) []byte {
	t.Helper()
	f, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	put := func(name string, data []byte) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		name := strings.TrimPrefix(h.Name, "./")
		if strings.HasSuffix(name, ".json") && !strings.Contains(name, "blobs/") {
			data = compatAddUnknown(t, name, data)
		}
		put(name, data)
	}
	put("future/extra-table.json", []byte(`[{"path":"/x","new_kind":1}]`))
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func compatAddUnknown(t *testing.T, name string, data []byte) []byte {
	t.Helper()
	if name == "globs.json" || name == "dirs.json" {
		// Pattern/dir -> []string maps: every key is a record, so there is no
		// "unknown field" to add without adding a record. Left untouched.
		return data
	}
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return data // not JSON we understand: leave as is
	}
	switch x := v.(type) {
	case map[string]any:
		x["x_future_field"] = map[string]any{"nested": []any{1, "two"}}
	case []any:
		for _, e := range x {
			if m, ok := e.(map[string]any); ok {
				m["x_future_field"] = true
			}
		}
		if name == "commands/index.json" {
			x = append(x, map[string]any{"argv": []any{"dsd-future-probe", "--unknown"}, "exit": 0, "x_future_field": 1})
			v = x
		}
	}
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCompatForwardUnknownFields(t *testing.T) {
	for _, p := range compatManifestPaths(t) {
		p := p
		t.Run(filepath.Base(p), func(t *testing.T) {
			orig, err := LoadTarball(filepath.Join(compatRoot(), p))
			if err != nil {
				t.Fatalf("load original: %v", err)
			}
			dst := filepath.Join(t.TempDir(), "future.tar.gz")
			if err := os.WriteFile(dst, compatInjectUnknown(t, filepath.Join(compatRoot(), p)), 0o600); err != nil {
				t.Fatal(err)
			}
			fut, err := LoadTarball(dst)
			if err != nil {
				t.Fatalf("bundle with unknown fields/commands/files must load: %v", err)
			}
			// Same shape, except the one injected command.
			want := strings.Replace(compatShape(orig), fmt.Sprintf("cmds=%d", len(orig.cmds)), fmt.Sprintf("cmds=%d", len(orig.cmds)+1), 1)
			if got := compatShape(fut); got != want {
				t.Errorf("shape after unknown-field injection\n  want %s\n  got  %s", want, got)
			}
		})
	}
}
