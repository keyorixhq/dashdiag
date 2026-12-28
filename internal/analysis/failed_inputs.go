package analysis

import (
	"fmt"
	"strings"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/runner"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// toleratedInput declares that one collector reaches a verdict without one of
// its inputs: the collector reads it as an optional extra, or falls back to
// another input when it fails. Input is a source.Failure.Input ("file /path",
// "cmd name args..."); a trailing "*" matches any input with that prefix.
// Reason says why, in at least five words.
//
// The list may only shrink: TestToleratedInputsStillApply fails a row that no
// collector run asks for any more, so a row is deleted with the change that
// makes it unnecessary.
type toleratedInput struct {
	Collector, Input, Reason string
}

var toleratedInputs = []toleratedInput{}

func isTolerated(collector, input string) bool {
	for _, t := range toleratedInputs {
		if t.Collector != collector {
			continue
		}
		if p, ok := strings.CutSuffix(t.Input, "*"); ok && strings.HasPrefix(input, p) || t.Input == input {
			return true
		}
	}
	return false
}

// leftFailures is the failed inputs of r that leave its check unverified:
// failures of a class that counts (source.Class.Leaves), not tolerated.
func leftFailures(r runner.Result) []source.Failure {
	var out []source.Failure
	for _, f := range r.Failed {
		if f.Class.Leaves() && !isTolerated(r.Name, f.Input) {
			out = append(out, f)
		}
	}
	return out
}

// hasFinding reports whether a check already says something is wrong or was
// not looked at, so a failed input does not need its own note.
func hasFinding(ins []models.Insight) bool {
	for _, i := range ins {
		if i.Unverified || i.Level == "WARN" || i.Level == "CRIT" {
			return true
		}
	}
	return false
}

var classWords = map[source.Class]string{
	source.ClassPermission: "permission denied",
	source.ClassTimeout:    "timed out",
	source.ClassIO:         "read error",
	source.ClassExec:       "command could not run",
	source.ClassGap:        "not recorded in the replay bundle",
}

// failedInputInsights adds one Unverified INFO to a check that asked for an
// input, did not get it, and reports no finding: without it the check reads
// OK on data it never saw. The note names the first failed input and its
// class; the reason follows the class (needs_root only for a permission
// failure on a non-root run).
func failedInputInsights(r runner.Result, got []models.Insight) []models.Insight {
	left := leftFailures(r)
	if len(left) == 0 || hasFinding(got) {
		return got
	}
	f := left[0]
	msg := fmt.Sprintf("%s not verified — could not read %s (%s)", r.Name, strings.TrimPrefix(strings.TrimPrefix(f.Input, "file "), "cmd "), classWords[f.Class])
	if n := len(left) - 1; n > 0 {
		msg += fmt.Sprintf(" and %d more input(s)", n)
	}
	switch f.Class {
	case source.ClassPermission:
		return append(got, needsRootInsight("INFO", r.Name, msg, nil))
	case source.ClassTimeout:
		return append(got, unverifiedInsight(models.ReasonTimeout, "INFO", r.Name, msg, nil))
	case source.ClassGap:
		return append(got, unverifiedInsight(models.ReasonNotRecorded, "INFO", r.Name, msg, nil))
	case source.ClassExec:
		return append(got, unverifiedInsight(models.ReasonCollectorError, "INFO", r.Name, msg, nil))
	}
	return append(got, unverifiedInsight(models.ReasonUnreadable, "INFO", r.Name, msg, nil))
}
