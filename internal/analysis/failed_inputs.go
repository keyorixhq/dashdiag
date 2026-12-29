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
// Class, when set, limits the row to that failure class. Reason says why, in
// at least five words.
//
// The list may only shrink: TestToleratedInputsStillApply fails a row that no
// collector run asks for any more, so a row is deleted with the change that
// makes it unnecessary.
type toleratedInput struct {
	Collector, Input string
	Class            source.Class
	Reason           string
}

var toleratedInputs = []toleratedInput{
	{"Network", "cached net/connectivity", source.ClassGap,
		"the ping/DNS probe runs only when network is allowed; a bundle captured without it replays as probe not run, as the live run reported"},
}

// ToleratedInput is one row of the tolerated-input list, for the guard tests.
type ToleratedInput = toleratedInput

// ToleratedInputs returns a copy of the tolerated-input list.
func ToleratedInputs() []ToleratedInput { return append([]ToleratedInput(nil), toleratedInputs...) }

// Matches reports whether the row tolerates failure f of collector.
func (t toleratedInput) Matches(collector string, f source.Failure) bool {
	if t.Collector != collector || t.Class != "" && t.Class != f.Class {
		return false
	}
	p, ok := strings.CutSuffix(t.Input, "*")
	return ok && strings.HasPrefix(f.Input, p) || t.Input == f.Input
}

func isTolerated(collector string, f source.Failure) bool {
	for _, t := range toleratedInputs {
		if t.Matches(collector, f) {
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
		if f.Class.Leaves() && !isTolerated(r.Name, f) {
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
	source.ClassExec:       "command failed",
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
	msg := fmt.Sprintf("%s not verified — could not read %s", r.Name, failedInputWords(f))
	var hints []string
	if n := len(left) - 1; n > 0 {
		msg += fmt.Sprintf(" and %d more input(s)", n)
		for _, f := range left { // every input is named, not only the first
			hints = append(hints, "not read: "+failedInputWords(f))
		}
	}
	switch f.Class {
	case source.ClassPermission:
		return append(got, needsRootInsight("INFO", r.Name, msg, hints))
	case source.ClassTimeout:
		return append(got, unverifiedInsight(models.ReasonTimeout, "INFO", r.Name, msg, hints))
	case source.ClassGap:
		return append(got, unverifiedInsight(models.ReasonNotRecorded, "INFO", r.Name, msg, hints))
	case source.ClassExec:
		return append(got, unverifiedInsight(models.ReasonCollectorError, "INFO", r.Name, msg, hints))
	}
	return append(got, unverifiedInsight(models.ReasonUnreadable, "INFO", r.Name, msg, hints))
}

// failedInputWords is "<input> (<class>)", with the "file "/"cmd " kind dropped.
func failedInputWords(f source.Failure) string {
	return strings.TrimPrefix(strings.TrimPrefix(f.Input, "file "), "cmd ") + " (" + classWords[f.Class] + ")"
}
