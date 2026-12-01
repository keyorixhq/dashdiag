package analysis

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

func TestCheckWorldWritableFiles(t *testing.T) {
	got := checkWorldWritable(models.SecurityInfo{WorldWritableFiles: []string{"/etc/app.conf", "/usr/local/bin/x"}})
	if len(got) != 1 || got[0].Level != "WARN" || !strings.Contains(got[0].Message, "2 world-writable file(s)") {
		t.Fatalf("want one WARN naming 2 files, got %+v", got)
	}
	if got := checkWorldWritable(models.SecurityInfo{}); len(got) != 0 {
		t.Errorf("clean host must produce nothing, got %+v", got)
	}
}
