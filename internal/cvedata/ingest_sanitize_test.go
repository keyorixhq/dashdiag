package cvedata

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The snapshot is a feed file that may come from a mirror or a shared directory.
func TestLoadSnapshot_SanitizesText(t *testing.T) {
	bad := "s\x1b]0;T\x07\u202ex"
	data, err := json.Marshal(Snapshot{Source: bad, CVEs: map[string]SnapshotCVE{"CVE-2026-0001" + bad: {Summary: bad, Severity: bad}}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "snap.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := LoadSnapshot(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(s.Source, "\x1b\x07\u202e") {
		t.Errorf("source kept unsafe characters: %q", s.Source)
	}
	for k, v := range s.CVEs {
		if strings.ContainsAny(k+v.Summary+v.Severity, "\x1b\x07\u202e") {
			t.Errorf("entry kept unsafe characters: %q %q", k, v.Summary)
		}
	}
}
