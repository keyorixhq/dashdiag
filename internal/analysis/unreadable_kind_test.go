package analysis

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// A kernel log or journal that could not be read for a reason other than
// permission is a plain Unverified that floors the verdict; only a permission
// failure on a non-root run is the not-floored needs-root kind.
func TestUnreadableByKind_OOMAndLogs(t *testing.T) {
	oom := func(kind string) []models.Insight {
		return checkOOM(models.OOMInfo{Available: true, StatusReason: "kernel log unreadable", StatusKind: kind})
	}
	logs := func(kind string) []models.Insight {
		return checkLogs(models.LogsInfo{ErrorScanFailed: true, ErrorCountUnverified: true, ErrorScanKind: kind}, defaultThresh)
	}
	cases := []struct {
		kind      string
		root      bool
		wantRoot  bool
		wantState string
	}{
		{"", false, true, models.ReasonNeedsRoot},
		{models.ReasonUnreadable, false, true, models.ReasonNeedsRoot},
		{models.ReasonUnreadable, true, false, models.ReasonUnreadable},
		{models.ReasonCollectorError, false, false, models.ReasonCollectorError},
		{models.ReasonTimeout, false, false, models.ReasonTimeout},
		{models.ReasonTimeout, true, false, models.ReasonTimeout},
	}
	for _, tc := range cases {
		withRoot(t, tc.root)
		for name, got := range map[string][]models.Insight{"OOM": oom(tc.kind), "Logs": logs(tc.kind)} {
			var u *models.Insight
			for i := range got {
				if got[i].Unverified && got[i].Check == name {
					u = &got[i]
				}
			}
			if u == nil {
				t.Fatalf("%s kind=%q root=%v: no unverified insight in %+v", name, tc.kind, tc.root, got)
			}
			if u.NeedsRoot != tc.wantRoot || u.UnverifiedReason != tc.wantState {
				t.Errorf("%s kind=%q root=%v: NeedsRoot=%v reason=%q, want NeedsRoot=%v reason=%q",
					name, tc.kind, tc.root, u.NeedsRoot, u.UnverifiedReason, tc.wantRoot, tc.wantState)
			}
		}
	}
}
