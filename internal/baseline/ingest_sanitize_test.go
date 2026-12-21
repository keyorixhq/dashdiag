package baseline

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const ingestHostile = "h\x1b]0;T\x07\u202ex\u009by"

// A baseline file is read back from disk and can be edited, restored from a
// backup or shared between hosts, so its text is untrusted on load.
func TestLoadBaseline_SanitizesText(t *testing.T) {
	snap := Snapshot{Hostname: ingestHostile, Version: ingestHostile, Checks: []CheckResult{{Name: ingestHostile}}}
	data, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "b.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{"hostname": got.Hostname, "version": got.Version, "check": got.Checks[0].Name} {
		if strings.ContainsAny(s, "\x1b\x07\u202e\u009b") {
			t.Errorf("%s kept unsafe characters: %q", name, s)
		}
		if !strings.HasPrefix(s, "h]0;T") && name == "hostname" {
			t.Errorf("hostname lost its printable text: %q", s)
		}
	}
}
