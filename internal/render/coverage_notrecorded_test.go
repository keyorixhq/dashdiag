package render

import (
	"errors"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

// A replayed collector whose error came from a recording gap is reported as
// not_recorded in the coverage summary, the same reason its insight carries.
func TestCoverage_ReplayGapErrorIsNotRecorded(t *testing.T) {
	results := []runner.Result{{Name: "Disk", Err: errors.New("df: no output"), NotRecorded: true}}
	cov := Coverage(results, nil)
	if c := covOf(t, cov, "Disk"); c.Reason != models.ReasonNotRecorded {
		t.Errorf("reason = %q, want %q", c.Reason, models.ReasonNotRecorded)
	}
	if cov.Reasons[models.ReasonNotRecorded] != 1 || cov.Reasons[models.ReasonCollectorError] != 0 {
		t.Errorf("reasons = %v, want one not_recorded and no collector_error", cov.Reasons)
	}
}

// A live error (NotRecorded unset) keeps its own reason.
func TestCoverage_LiveErrorKeepsCollectorError(t *testing.T) {
	cov := Coverage([]runner.Result{{Name: "Disk", Err: errors.New("df: boom")}}, nil)
	if c := covOf(t, cov, "Disk"); c.Reason != models.ReasonCollectorError {
		t.Errorf("reason = %q, want %q", c.Reason, models.ReasonCollectorError)
	}
}

// Every not_checked reason is exported as a series, including not_recorded.
func TestPrometheus_NotCheckedReasonSeriesCoverAllReasons(t *testing.T) {
	results := []runner.Result{{Name: "Disk", Err: errors.New("df: no output"), NotRecorded: true}}
	prom := PrometheusMetrics(results, nil)
	for _, r := range models.UnverifiedReasons {
		if !strings.Contains(prom, `dsd_checks_not_checked{reason="`+r+`"}`) {
			t.Errorf("no series for reason %q:\n%s", r, prom)
		}
	}
	if !strings.Contains(prom, `dsd_checks_not_checked{reason="not_recorded"} 1`) {
		t.Errorf("not_recorded count missing:\n%s", prom)
	}
}
