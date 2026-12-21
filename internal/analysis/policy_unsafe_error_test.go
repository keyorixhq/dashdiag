package analysis

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A policy file is often kept in a repository or handed over for a CI run; the
// parser's error message can quote a bad value, so it must not carry control
// characters to the terminal.
func TestLoadPolicy_ErrorTextHasNoControlCharacters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	body := "ram_warn_pct: \"\\e]0;T\\a\\u202e\"\ndeny:\n  - \"\\e[31mWARN\"\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadPolicy(path)
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, bad := range []string{"\x1b", "\x07", "\u202e"} {
		if strings.Contains(err.Error(), bad) {
			t.Errorf("error text contains %q: %q", bad, err.Error())
		}
	}
}
