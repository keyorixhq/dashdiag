package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/testutil/srcpath"
)

// TestREADMECommandTableListsEveryVisibleCommand keeps the README "Commands"
// table in step with the CLI (DD-CONSISTENCY-1 F26: 22 visible commands were
// missing). Every top-level command that `dsd --help` shows must appear in
// README.md as an inline `dsd <name>`. Hidden commands and cobra's own
// help/completion are exempt.
func TestREADMECommandTableListsEveryVisibleCommand(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(srcpath.RepoRoot(), "README.md"))
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	readme := string(b)

	checked := 0
	for _, c := range rootCmd.Commands() {
		name := c.Name()
		if c.Hidden || !c.IsAvailableCommand() || name == "help" || name == "completion" {
			continue
		}
		checked++
		if !strings.Contains(readme, "`dsd "+name) {
			t.Errorf("README.md has no `dsd %s` entry; add it to the Commands table", name)
		}
	}
	if checked < 30 {
		t.Fatalf("only %d visible top-level commands found: the command tree did not register", checked)
	}
}
