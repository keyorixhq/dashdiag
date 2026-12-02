package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Not t.Parallel(): t.Setenv redirects HOME.
func TestStorePath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	got := StorePath()
	if os.Getuid() == 0 {
		if got != "/var/lib/dashdiag/store.jsonl" {
			t.Errorf("root StorePath = %q, want /var/lib/dashdiag/store.jsonl", got)
		}
		return
	}
	if want := filepath.Join(home, ".dsd", "store.jsonl"); got != want {
		t.Errorf("StorePath = %q, want %q", got, want)
	}
	if strings.HasPrefix(got, "/var/lib") {
		t.Errorf("a non-root run must never write under /var/lib, got %q", got)
	}

	t.Setenv("HOME", "")
	if got := StorePath(); got != "" {
		t.Errorf("without a home directory StorePath must be empty, got %q", got)
	}
}
