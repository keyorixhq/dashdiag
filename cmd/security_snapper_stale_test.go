package cmd

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
)

// A snapshot older than checkSnapper's 24h WARN threshold must not print "ok".
func TestSnapperSectionStaleIsWarn(t *testing.T) {
	out := captureStdout(t, func() {
		printSnapperSection(&models.SnapperInfo{Available: true, SnapshotCount: 3, LastSnapshotH: 80}, output.ModePlain)
	})
	if !strings.Contains(out, "80h ago") || !strings.Contains(out, "WARN") {
		t.Errorf("an 80h-old snapshot should be a WARN line, got:\n%s", out)
	}
}
