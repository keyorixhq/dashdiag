//go:build linux

package cmd

// Release-compatibility replay (DDCOMPAT-1): every committed bundle in
// testdata/compat/MANIFEST.tsv is replayed on HEAD and its verdict class,
// derived exit code and per-check statuses are compared with the manifest and
// the committed golden map. A difference passes only when it has an exact entry
// in testdata/compat/DOCUMENTED-CHANGES.tsv whose changelog line exists in
// CHANGELOG.md or changelog.d/. A documented difference that no longer occurs
// fails too (stale entry).
//
// WHAT THIS DOES NOT VERIFY: expected values come from the manifest (golden
// derived), not from running the old release; check detail text and insights
// are not compared; the two fixtures are one host. The "exit code" is the one
// the verdict level maps to (OK 0, WARN 1, CRIT 2), not a process run.

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/render"
)

func compatReadFile(t *testing.T, rel ...string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(append([]string{dd2RepoRoot()}, rel...)...))
	if err != nil {
		t.Fatalf("read %v: %v", rel, err)
	}
	return string(raw)
}

func compatManifestRows(t *testing.T) []compatRow {
	t.Helper()
	manifest := compatParseTSV(compatReadFile(t, "testdata", "compat", "MANIFEST.tsv"))
	rows := make([]compatRow, 0, len(manifest))
	for _, f := range manifest {
		if len(f) < 8 {
			t.Fatalf("MANIFEST.tsv row has %d columns, want >= 8: %q", len(f), f)
		}
		rows = append(rows, compatRow{Path: f[0], SHA256: f[1], Verdict: f[6], Exit: f[7]})
	}
	if len(rows) == 0 {
		t.Fatal("MANIFEST.tsv lists no bundles")
	}
	return rows
}

func compatDocs(t *testing.T) []compatDoc {
	t.Helper()
	changes := compatParseTSV(compatReadFile(t, "testdata", "compat", "DOCUMENTED-CHANGES.tsv"))
	docs := make([]compatDoc, 0, len(changes))
	for _, f := range changes {
		if len(f) != 5 || strings.TrimSpace(f[4]) == "" {
			t.Fatalf("DOCUMENTED-CHANGES.tsv row needs 5 columns with a changelog line: %q", f)
		}
		docs = append(docs, compatDoc{f[0], f[1], f[2], f[3], f[4]})
	}
	return docs
}

func compatChangelogText(t *testing.T) string {
	t.Helper()
	text := compatReadFile(t, "CHANGELOG.md")
	entries, _ := os.ReadDir(filepath.Join(dd2RepoRoot(), "changelog.d"))
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".md") {
			text += "\n" + compatReadFile(t, "changelog.d", e.Name())
		}
	}
	return text
}

func compatGolden(t *testing.T, bundlePath string) map[string]string {
	t.Helper()
	g := map[string]string{}
	raw := compatReadFile(t, strings.TrimSuffix(bundlePath, ".tar.gz")+".golden.json")
	if err := jsonUnmarshalStringMap(raw, &g); err != nil {
		t.Fatalf("golden for %s: %v", bundlePath, err)
	}
	return g
}

// compatDropQuiet removes the checks at OK or INFO from a per-check level map.
func compatDropQuiet(m map[string]string) {
	for k, v := range m {
		if v == "OK" || v == "INFO" {
			delete(m, k)
		}
	}
}

func TestCompatReplayMatchesManifest(t *testing.T) {
	docs := compatDocs(t)
	changelog := compatChangelogText(t)
	for _, d := range docs {
		if !strings.Contains(changelog, d.ChangelogLine) {
			t.Errorf("documented change %s %s: changelog line not found in CHANGELOG.md or changelog.d: %q", d.Path, d.Field, d.ChangelogLine)
		}
	}
	for _, row := range compatManifestRows(t) {
		row := row
		t.Run(filepath.Base(row.Path), func(t *testing.T) {
			full := filepath.Join(dd2RepoRoot(), row.Path)
			raw, err := os.ReadFile(full)
			if err != nil {
				t.Fatal(err)
			}
			if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != row.SHA256 {
				t.Fatalf("%s content changed (sha256 %x) — update MANIFEST.tsv with the new content commit and release", row.Path, sum)
			}
			b, err := loadBundle(full)
			if err != nil {
				t.Fatalf("load %s: %v", row.Path, err)
			}
			results, insights, _ := replayBundle(b, false, false, false, false)
			jo := render.BuildJSONOutput(results, insights)
			level := render.Verdict(results, insights).Level
			obs := compatObs{Verdict: level, Exit: compatExitForLevel(level), Checks: verdictMap(results, insights)}
			if jo.Verdict != level {
				t.Fatalf("JSON verdict %q disagrees with render.Verdict %q", jo.Verdict, level)
			}
			golden := compatGolden(t, row.Path)
			if os.Geteuid() != 0 {
				// What a non-root run cannot read moves a check between OK and INFO,
				// so below root only the checks that raise a verdict are compared.
				compatDropQuiet(golden)
				compatDropQuiet(obs.Checks)
			}
			unlisted, stale := compatUnexplained(row.Path, compatDiffs(row, golden, obs), docs)
			for _, d := range unlisted {
				t.Errorf("%s: undocumented difference vs manifest/golden: %s (add a DOCUMENTED-CHANGES.tsv entry with the changelog line, or fix the regression)", row.Path, d)
			}
			for _, s := range stale {
				t.Errorf("%s: documented difference no longer occurs: %s %s -> %s", row.Path, s.Field, s.From, s.To)
			}
		})
	}
}

// A bundle written by a newer release (unknown fields, one unknown recorded
// command, one unknown file) must replay on HEAD with the same per-check
// verdicts as the original.
func TestCompatForwardReplayUnknownAdditions(t *testing.T) {
	for _, row := range compatManifestRows(t) {
		row := row
		t.Run(filepath.Base(row.Path), func(t *testing.T) {
			full := filepath.Join(dd2RepoRoot(), row.Path)
			orig, err := loadBundle(full)
			if err != nil {
				t.Fatalf("load original: %v", err)
			}
			r0, i0, _ := replayBundle(orig, false, false, false, false)
			want := verdictMap(r0, i0)

			src, err := os.ReadFile(full)
			if err != nil {
				t.Fatal(err)
			}
			fut, err := compatInjectUnknownBytes(src)
			if err != nil {
				t.Fatalf("inject: %v", err)
			}
			dst := filepath.Join(t.TempDir(), "future.tar.gz")
			if err := os.WriteFile(dst, fut, 0o600); err != nil {
				t.Fatal(err)
			}
			b, err := loadBundle(dst)
			if err != nil {
				t.Fatalf("bundle with unknown additions must load: %v", err)
			}
			r1, i1, _ := replayBundle(b, false, false, false, false)
			got := verdictMap(r1, i1)
			if !sameVerdicts(want, got) {
				t.Errorf("verdict map changed after unknown additions\n want %v\n got  %v", want, got)
			}
		})
	}
}
