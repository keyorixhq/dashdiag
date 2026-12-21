package render

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/dashdiag/internal/baseline"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
)

const reportHostile = "x\x1b]0;T\x07\u202e\u009by"

func hostileSnapshot() (*baseline.Snapshot, []models.Insight) {
	snap := &baseline.Snapshot{
		Hostname:  reportHostile,
		Timestamp: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC),
		Checks:    []baseline.CheckResult{{Name: reportHostile}},
	}
	ins := []models.Insight{{Level: "WARN", Check: "disk", Message: "device " + reportHostile, Hints: []string{reportHostile}}}
	return snap, ins
}

func requireReportClean(t *testing.T, where, out string) {
	t.Helper()
	for _, bad := range []string{"\x1b", "\x07", "\u202e", "\u009b"} {
		if strings.Contains(out, bad) {
			t.Errorf("%s: output contains %q", where, bad)
		}
	}
}

// Reports are written to files and shared; whatever the snapshot or an
// insight carries, the finished text holds no characters a terminal or an
// editor would act on.
func TestReportBuilders_NoControlCharacters(t *testing.T) {
	snap, ins := hostileSnapshot()

	requireReportClean(t, "markdown", BuildMarkdownReport(snap, ins, time.Second, nil))
	requireReportClean(t, "share text", RenderShareText(snap, ins, reportHostile))
	html, err := BuildHTMLReport(snap, ins, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	requireReportClean(t, "html", html)
}

func TestPrintDiff_SanitizesHostname(t *testing.T) {
	snap, _ := hostileSnapshot()
	for _, mode := range []output.OutputMode{output.ModePlain, output.ModeHuman} {
		var buf bytes.Buffer
		if err := PrintDiff(&buf, snap, snap, mode); err != nil {
			t.Fatal(err)
		}
		// Human mode may add its own colour sequences; the hostile title
		// sequences are the ones to look for.
		out := buf.String()
		bads := []string{"\x07", "\u202e", "\u009b"}
		if mode == output.ModePlain {
			bads = append(bads, "\x1b")
		}
		for _, bad := range bads {
			if strings.Contains(out, bad) {
				t.Errorf("mode %v: output contains %q", mode, bad)
			}
		}
	}
}
