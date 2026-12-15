package render

import (
	"errors"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

// F07: a check that is both a failed collector and an Unverified insight must
// be named and counted once on the Nagios line.
func TestNagiosLineCountsFailedAndUnverifiedCheckOnce(t *testing.T) {
	res := []runner.Result{
		{Name: "Swap", Err: errors.New("boom")},
		{Name: "IO", Err: errors.New("boom")},
	}
	ins := []models.Insight{
		{Level: "INFO", Check: "Swap", Unverified: true},
		{Level: "INFO", Check: "IO", Unverified: true},
		{Level: "INFO", Check: "Drives", Unverified: true},
	}
	full, code := NagiosLine(res, ins)
	line, _, _ := strings.Cut(full, "\n") // detail lines below legitimately repeat names
	if code != 1 {
		t.Fatalf("code=%d line=%q", code, line)
	}
	if !strings.Contains(line, "3 check(s) failed to run") {
		t.Errorf("want 3 distinct checks counted, got %q", line)
	}
	for _, name := range []string{"Swap", "IO", "Drives"} {
		if n := strings.Count(line, name); n != 1 {
			t.Errorf("%s named %d times in %q", name, n, line)
		}
	}
}

// F16: the Nagios line counts distinct checks (the names it prints), not
// insights; two WARN insights of one check are "1 warning". The unit is
// documented in COMPATIBILITY.md.
func TestNagiosLineCountsDistinctChecksNotInsights(t *testing.T) {
	ins := []models.Insight{
		{Level: "WARN", Check: "Disk"},
		{Level: "WARN", Check: "Disk"},
		{Level: "WARN", Check: "Swap"},
	}
	line, code := NagiosLine(nil, ins)
	if code != 1 || !strings.Contains(line, "2 warning") {
		t.Fatalf("code=%d line=%q", code, line)
	}
	if v := Verdict(nil, ins); v.Warn != 3 {
		t.Fatalf("Verdict.Warn counts insights (the JSON counts.warn contract); got %d", v.Warn)
	}
}
