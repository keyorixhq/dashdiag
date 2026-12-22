package cmd

// Comparison engine for the release-compatibility replay (DDCOMPAT-1). It is
// stdlib-only so it can be tested without running a replay.
//
// WHAT THIS DOES NOT VERIFY: it compares what it is given. Whether the
// "expected" side is itself correct is decided by how MANIFEST.tsv and the
// golden files were produced (see docs/fuzzing/release-replay.md).

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

type compatRow struct {
	Path, SHA256, Verdict string
	Exit                  string
}

type compatObs struct {
	Verdict string
	Exit    string
	Checks  map[string]string
}

type compatDoc struct {
	Path, Field, From, To, ChangelogLine string
}

type compatDiff struct{ Field, From, To string }

func (d compatDiff) String() string { return fmt.Sprintf("%s: %s -> %s", d.Field, d.From, d.To) }

func compatParseTSV(raw string) [][]string {
	var out [][]string
	for i, ln := range strings.Split(strings.TrimRight(raw, "\n"), "\n") {
		if i == 0 || strings.TrimSpace(ln) == "" {
			continue
		}
		out = append(out, strings.Split(ln, "\t"))
	}
	return out
}

func compatDiffs(row compatRow, golden map[string]string, obs compatObs) []compatDiff {
	var d []compatDiff
	if row.Verdict != obs.Verdict {
		d = append(d, compatDiff{"verdict", row.Verdict, obs.Verdict})
	}
	if row.Exit != obs.Exit {
		d = append(d, compatDiff{"exit", row.Exit, obs.Exit})
	}
	names := map[string]bool{}
	for k := range golden {
		names[k] = true
	}
	for k := range obs.Checks {
		names[k] = true
	}
	keys := make([]string, 0, len(names))
	for k := range names {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		g, gok := golden[k]
		o, ook := obs.Checks[k]
		if !gok {
			g = "-"
		}
		if !ook {
			o = "-"
		}
		if g != o {
			d = append(d, compatDiff{"check:" + k, g, o})
		}
	}
	return d
}

// compatUnexplained returns the diffs not covered by an exact documented entry
// (same path, field, from and to) and the documented entries for path that
// matched no diff (stale).
func compatUnexplained(path string, diffs []compatDiff, docs []compatDoc) (unlisted []compatDiff, stale []compatDoc) {
	used := make([]bool, len(docs))
	for _, d := range diffs {
		hit := false
		for i, c := range docs {
			if c.Path == path && c.Field == d.Field && c.From == d.From && c.To == d.To {
				used[i], hit = true, true
			}
		}
		if !hit {
			unlisted = append(unlisted, d)
		}
	}
	for i, c := range docs {
		if c.Path == path && !used[i] {
			stale = append(stale, c)
		}
	}
	return unlisted, stale
}

func compatExitForLevel(level string) string {
	switch level {
	case "OK":
		return "0"
	case "WARN":
		return "1"
	case "CRIT":
		return "2"
	}
	return "?" + level
}

// compatInjectUnknownBytes copies a bundle tarball adding unknown fields to the
// manifest and each index entry, one unknown recorded command and one unknown
// file. glob/dir maps are left alone (every key there is a record).
func compatInjectUnknownBytes(src []byte) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(src))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	put := func(name string, data []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		name := strings.TrimPrefix(h.Name, "./")
		if strings.HasSuffix(name, ".json") && !strings.Contains(name, "blobs/") &&
			name != "globs.json" && name != "dirs.json" {
			var v any
			if json.Unmarshal(data, &v) == nil {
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
						v = append(x, map[string]any{"argv": []any{"dsd-future-probe", "--unknown"}, "exit": 0, "x_future_field": 1})
					}
				}
				if data, err = json.Marshal(v); err != nil {
					return nil, err
				}
			}
		}
		if err := put(name, data); err != nil {
			return nil, err
		}
	}
	if err := put("future/extra-table.json", []byte(`[{"path":"/x","new_kind":1}]`)); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func jsonUnmarshalStringMap(raw string, out *map[string]string) error {
	return json.Unmarshal([]byte(raw), out)
}
