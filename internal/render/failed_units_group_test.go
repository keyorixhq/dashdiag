package render

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

// fourteenFailedUnits is what checkSystemd emits for 14 plain failed units.
func fourteenFailedUnits() []models.Insight {
	ins := make([]models.Insight, 0, 14)
	for i := range 14 {
		u := fmt.Sprintf("app%02d.service", i)
		ins = append(ins, models.Insight{Level: "CRIT", Check: "Systemd", Message: "unit " + u + " has failed",
			Hints: []string{"to inspect: systemctl status " + u, "to inspect: journalctl -u " + u + " -n 50"}})
	}
	return ins
}

const fourteenGrouped = "14 units have failed: app00.service, app01.service, app02.service, app03.service, app04.service, ... (+9 more)"

// The summary prints one finding for 14 plain failed units, with one set of
// hints, and the exit code is the same as before.
func TestPrintSummaryGroupsFailedUnits(t *testing.T) {
	ins := fourteenFailedUnits()
	var code int
	out := captureStdout(t, func() { code = NewRenderer(output.ModePlain).PrintSummary(ins, time.Second) })
	if n := strings.Count(out, "has failed"); n != 0 {
		t.Errorf("%d per-unit lines printed, want the grouped one only:\n%s", n, out)
	}
	if !strings.Contains(out, "CRIT: Systemd: "+fourteenGrouped) {
		t.Errorf("grouped finding missing:\n%s", out)
	}
	if n := strings.Count(out, "systemctl --failed"); n != 1 {
		t.Errorf("hint printed %d times, want 1:\n%s", n, out)
	}
	if code != exitCodeFromInsights(ins) || code != 2 {
		t.Errorf("exit code = %d, want 2 (unchanged)", code)
	}
}

// Two failed units keep their own lines in the summary.
func TestPrintSummaryTwoFailedUnitsNotGrouped(t *testing.T) {
	ins := fourteenFailedUnits()[:2]
	out := captureStdout(t, func() { NewRenderer(output.ModePlain).PrintSummary(ins, time.Second) })
	if strings.Count(out, "has failed") != 2 || strings.Contains(out, "units have failed") {
		t.Errorf("want two per-unit lines:\n%s", out)
	}
}

// The Systemd row shows the same grouped finding as the summary.
func TestSystemdRowShowsGroup(t *testing.T) {
	res := runner.Result{Name: "Systemd", Data: &models.SystemdInfo{Available: true}}
	out := captureStdout(t, func() { NewRenderer(output.ModePlain).printRow(res, fourteenFailedUnits()) })
	if !strings.Contains(out, fourteenGrouped) {
		t.Errorf("row = %q", out)
	}
}

// JSON keeps one insight per unit; the decoded text report groups them.
func TestJSONKeepsUnitsReportTextGroups(t *testing.T) {
	ins := fourteenFailedUnits()
	data, err := RenderJSON(nil, ins)
	if err != nil {
		t.Fatal(err)
	}
	var o JSONOutput
	if err := json.Unmarshal(data, &o); err != nil {
		t.Fatal(err)
	}
	if len(o.Insights) != 14 {
		t.Fatalf("JSON insights = %d, want 14 (one per unit)", len(o.Insights))
	}
	txt := RenderReportText(o)
	if !strings.Contains(txt, fourteenGrouped) || strings.Contains(txt, "has failed") {
		t.Errorf("report text:\n%s", txt)
	}
	if len(o.Insights) != 14 {
		t.Error("RenderReportText modified the decoded report")
	}
}

// The share text and the top catch use the grouped finding too.
func TestShareTextGroupsFailedUnits(t *testing.T) {
	ins := fourteenFailedUnits()
	tc, ok := TopCatchLine(ins)
	if !ok || tc.Summary != fourteenGrouped || tc.Fix != "to inspect: systemctl --failed" {
		t.Errorf("top catch = %+v", tc)
	}
	acts := filterActionable(ins)
	if len(acts) != 1 || acts[0].Message != fourteenGrouped {
		t.Errorf("actionable = %+v", acts)
	}
}
