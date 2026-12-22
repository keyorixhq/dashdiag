package render

import (
	"fmt"
	"sort"
	"strings"

	"github.com/keyorixhq/dashdiag/internal/baseline"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

// This file is the ONE place a check's coverage (checked / not checked / not
// applicable) is derived, next to Verdict. DD-COVERAGE-1: status alone cannot
// tell "looked, fine" from "did not look" from "nothing to look at", so every
// output asks Coverage instead of re-deriving it. TestGuardC_* fails if an output
// does, and if a collector cannot resolve to exactly one coverage value.
//
// The rule, applied everywhere:
//
//   - A collector that returned an error (or timed out, or panicked) is
//     not_checked, reason timeout / unreadable / collector_error.
//   - A collector that returned nothing (nil data) or reports itself absent
//     (Available=false) with no insight is not_applicable (not_supported_platform
//     / not_present). This is exactly the set checks[] has always omitted.
//   - A collector that is absent but still carries an Unverified insight (the
//     tool is there, the cluster is not reachable) is not_checked: something said
//     it could not look.
//   - Any other collector is checked. If some of what it checks could not be
//     read (an Unverified insight owned by it), it stays checked and lists those
//     in not_checked_subchecks: the rest of it did run. "Nothing meaningful ran"
//     is therefore never inferred from insights, only from an error or an absent
//     collector, which the collector itself reports.
//
// The verdict is untouched: Verdict still floors on every not_checked item
// except needs_root ones (TestCoverageMatchesVerdict pins the two together).

// ownedInsights is what the insights say about one collector result.
type ownedInsights struct {
	count      int               // insights of any level
	unverified []models.SubCheck // the Unverified ones, as sub-checks
}

// ownInsights assigns every insight to the result that owns it (at most one, so
// an Unverified one is counted once); Unverified insights no result owns are
// returned as orphans.
func ownInsights(results []runner.Result, insights []models.Insight) (map[string]*ownedInsights, []models.SubCheck) {
	names := make([]string, 0, len(results))
	for _, r := range results {
		names = append(names, r.Name)
	}
	owned := map[string]*ownedInsights{}
	var orphans []models.SubCheck
	for _, ins := range insights {
		owner := insightOwner(ins.Check, names)
		if owner == "" {
			if ins.Unverified {
				orphans = append(orphans, subCheckOf(ins))
			}
			continue
		}
		pc := owned[owner]
		if pc == nil {
			pc = &ownedInsights{}
			owned[owner] = pc
		}
		pc.count++
		if ins.Unverified {
			pc.unverified = append(pc.unverified, subCheckOf(ins))
		}
	}
	return owned, orphans
}

// Coverage derives the coverage of one run from the collector results and the
// insights analysis produced from them.
func Coverage(results []runner.Result, insights []models.Insight) models.CoverageSummary {
	owned, orphans := ownInsights(results, insights)

	var sum models.CoverageSummary
	seenItem := map[string]string{} // check name -> reason of the item already counted
	addItem := func(name, reason string) {
		prev, ok := seenItem[name]
		switch {
		case !ok:
			seenItem[name] = reason
			sum.NotChecked++
			addReason(&sum, reason)
		case prev == models.ReasonNeedsRoot && reason != models.ReasonNeedsRoot:
			// The same check is both root-only and otherwise unverified: the
			// worse one (it floors the verdict) is what the user is told.
			addReasonDelta(&sum, prev, -1)
			addReason(&sum, reason)
			seenItem[name] = reason
		}
	}

	seenResult := map[string]bool{}
	for _, r := range results {
		if seenResult[r.Name] {
			continue // a name appears once, as in checks[]
		}
		seenResult[r.Name] = true
		pc := owned[r.Name]
		if pc == nil {
			pc = &ownedInsights{}
		}
		cc := classifyResult(r, pc)
		if cc.Coverage == models.CoverageNotChecked {
			addItem(cc.Name, cc.Reason)
		}
		for _, sc := range cc.NotCheckedSubchecks {
			addItem(sc.Check, sc.Reason)
		}
		switch cc.Coverage {
		case models.CoverageChecked:
			sum.Checked++
			if len(cc.NotCheckedSubchecks) > 0 {
				sum.Partial++
			}
		case models.CoverageNotApplicable:
			sum.NotApplicable++
		}
		sum.Checks = append(sum.Checks, cc)
	}
	// An Unverified insight no collector result owns still says something was
	// not looked at (the verdict floors on it): keep it visible and counted.
	for _, sc := range orphans {
		addItem(sc.Check, sc.Reason)
		sum.Checks = append(sum.Checks, models.CheckCoverage{
			Name: sc.Check, Coverage: models.CoverageNotChecked, Reason: sc.Reason,
		})
	}
	sort.SliceStable(sum.Checks, func(i, j int) bool { return sum.Checks[i].Name < sum.Checks[j].Name })
	return sum
}

// classifyResult applies the rule at the top of this file to one collector
// result and the insights it owns.
func classifyResult(r runner.Result, pc *ownedInsights) models.CheckCoverage {
	cc := models.CheckCoverage{Name: r.Name, Coverage: models.CoverageChecked}
	switch {
	case r.Absent != "":
		// Never run: its probe found nothing on this host (cmd.buildHealthRegistry).
		cc.Coverage, cc.Reason = models.CoverageNotApplicable, r.Absent
	case r.Err != nil:
		cc.Coverage, cc.Reason = models.CoverageNotChecked, errReason(r.Err)
		if r.NotRecorded && cc.Reason == models.ReasonCollectorError {
			// Same relabel as the analysis layer: an error caused by a replay
			// recording gap is not a host finding.
			cc.Reason = models.ReasonNotRecorded
		}
	case r.Data != nil && runner.IsAvailable(r.Data):
		cc.NotCheckedSubchecks = pc.unverified
	case len(pc.unverified) > 0:
		cc.Coverage, cc.Reason = models.CoverageNotChecked, worstReason(pc.unverified)
		cc.NotCheckedSubchecks = pc.unverified
	case pc.count > 0:
		// An insight about an absent collector is an actionable finding.
	case r.Data == nil:
		cc.Coverage, cc.Reason = models.CoverageNotApplicable, models.ReasonNotSupportedPlatform
	default:
		cc.Coverage, cc.Reason = models.CoverageNotApplicable, models.ReasonNotPresent
	}
	return cc
}

func addReason(s *models.CoverageSummary, reason string) { addReasonDelta(s, reason, 1) }

func addReasonDelta(s *models.CoverageSummary, reason string, d int) {
	if s.Reasons == nil {
		s.Reasons = map[string]int{}
	}
	s.Reasons[reason] += d
	if s.Reasons[reason] == 0 {
		delete(s.Reasons, reason)
	}
}

func subCheckOf(ins models.Insight) models.SubCheck {
	reason := models.ReasonUnverified // fallback: an insight that carries no cause
	switch {
	case ins.NeedsRoot:
		reason = models.ReasonNeedsRoot
	case ins.UnverifiedReason != "":
		reason = ins.UnverifiedReason
	}
	// The message is attacker-influenced text (replayed captures, log lines).
	return models.SubCheck{Check: ins.Check, Reason: reason, Message: output.SanitizeControl(ins.Message)}
}

// worstReason is the reason of the sub-checks as a whole: any that is not
// root-only wins, as it is the one that floors the verdict.
func worstReason(subs []models.SubCheck) string {
	for _, s := range subs {
		if s.Reason != models.ReasonNeedsRoot {
			return s.Reason
		}
	}
	return models.ReasonNeedsRoot
}

// insightOwner returns the result name an insight's Check belongs to: the exact
// name, else the longest name it is subsystem-qualified by ("Network/DNS",
// "Disk /var"), the same matching checks[] uses. "" when no result owns it.
func insightOwner(check string, names []string) string {
	best := ""
	for _, n := range names {
		if n == check || models.CheckOwnerAlias(check) == n {
			return n
		}
		if (strings.HasPrefix(check, n+"/") || strings.HasPrefix(check, n+" ")) && len(n) > len(best) {
			best = n
		}
	}
	return best
}

// errReason classifies a collector error (errors.Is only, see
// models.ReasonOfErr). A needs_root reason is never derived here: Verdict floors
// an errored collector, so it is not a root-only skip.
func errReason(err error) string { return models.ReasonOfErr(err) }

// CoverageAction is what the user can do about a not-checked reason.
func CoverageAction(reason string) string {
	switch reason {
	case models.ReasonNeedsRoot:
		return "re-run with sudo"
	case models.ReasonTimeout:
		return "re-run; if it repeats, run this check on its own"
	case models.ReasonUnreadable:
		return "check file permissions or re-run with sudo"
	case models.ReasonCollectorError:
		return "run this check on its own for the error"
	case models.ReasonParse:
		return "the tool's output was not recognised; report it with the INFO line"
	case models.ReasonNotRecorded:
		return "replay only: this bundle never recorded the input; re-capture with a current dsd"
	case models.ReasonUnverified:
		return "see the INFO line for what could not be read"
	}
	return ""
}

// NotCheckedItem is one thing that was not looked at, flattened for display.
type NotCheckedItem struct {
	Check, Reason, Message string
}

// Action is what to do about it.
func (i NotCheckedItem) Action() string { return CoverageAction(i.Reason) }

// NotCheckedItems lists what was not looked at, whole checks and sub-checks, in
// name order, one per distinct check name (the count CoverageSummary.NotChecked).
func NotCheckedItems(s *models.CoverageSummary) []NotCheckedItem {
	if s == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []NotCheckedItem
	add := func(it NotCheckedItem) {
		if !seen[it.Check] {
			seen[it.Check] = true
			out = append(out, it)
		}
	}
	for _, c := range s.Checks {
		if c.Coverage == models.CoverageNotChecked {
			add(NotCheckedItem{Check: c.Name, Reason: c.Reason})
		}
		for _, sc := range c.NotCheckedSubchecks {
			add(NotCheckedItem{Check: sc.Check, Reason: sc.Reason, Message: output.SanitizeControl(sc.Message)})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Check < out[j].Check })
	return out
}

// NotApplicableChecks lists the collectors with nothing to check on this host.
func NotApplicableChecks(s *models.CoverageSummary) []models.CheckCoverage {
	if s == nil {
		return nil
	}
	var out []models.CheckCoverage
	for _, c := range s.Checks {
		if c.Coverage == models.CoverageNotApplicable {
			out = append(out, c)
		}
	}
	return out
}

// reasonCounts renders "needs root: 2, timeout: 1" (most first, then by name).
func reasonCounts(s *models.CoverageSummary) string {
	type rc struct {
		reason string
		n      int
	}
	rcs := make([]rc, 0, len(s.Reasons))
	for r, n := range s.Reasons {
		rcs = append(rcs, rc{r, n})
	}
	sort.Slice(rcs, func(i, j int) bool {
		if rcs[i].n != rcs[j].n {
			return rcs[i].n > rcs[j].n
		}
		return rcs[i].reason < rcs[j].reason
	})
	parts := make([]string, len(rcs))
	for i, x := range rcs {
		parts[i] = fmt.Sprintf("%s: %d", strings.ReplaceAll(x.reason, "_", " "), x.n)
	}
	return strings.Join(parts, ", ")
}

// CoverageLine is the summary line every human output shares:
// "12 checked · 3 not checked (needs root: 2, timeout: 1) · 31 not applicable".
// A zero part is left out, except "checked".
func CoverageLine(s *models.CoverageSummary) string {
	if s == nil {
		return ""
	}
	parts := []string{fmt.Sprintf("%d checked", s.Checked)}
	if s.NotChecked > 0 {
		parts = append(parts, fmt.Sprintf("%d not checked (%s)", s.NotChecked, reasonCounts(s)))
	}
	if s.NotApplicable > 0 {
		parts = append(parts, fmt.Sprintf("%d not applicable", s.NotApplicable))
	}
	return strings.Join(parts, " · ")
}

// NewSnapshot is baseline.BuildSnapshot plus the run's coverage, so the reports,
// `dsd share` and the stored snapshot all carry it. Build a snapshot for output
// through this, not baseline.BuildSnapshot directly.
func NewSnapshot(results []runner.Result, insights []models.Insight) *baseline.Snapshot {
	snap := baseline.BuildSnapshot(results, insights)
	cov := Coverage(results, insights)
	snap.Coverage = &cov
	return snap
}

// coverageView is what the snapshot-based outputs (the Markdown and HTML
// reports, `dsd share`) print: the summary line, what was not looked at and the
// not-applicable names. A snapshot with no coverage (stored before it existed,
// or built without NewSnapshot) falls back to the insights alone: the line is
// left out because the checked/not-applicable counts are unknown, but what was
// not checked is still listed.
type coverageView struct {
	Line          string
	NotChecked    []NotCheckedItem
	NotApplicable []string // names, sorted
}

func coverageViewOf(snap *baseline.Snapshot, insights []models.Insight) coverageView {
	var cov *models.CoverageSummary
	var v coverageView
	if snap != nil && snap.Coverage != nil {
		cov = snap.Coverage
		v.Line = CoverageLine(cov)
	} else {
		derived := Coverage(nil, insights)
		cov = &derived
	}
	v.NotChecked = NotCheckedItems(cov)
	for _, na := range NotApplicableChecks(cov) {
		v.NotApplicable = append(v.NotApplicable, output.SanitizeControl(na.Name))
	}
	return v
}

// empty reports a view with nothing to print.
func (v coverageView) empty() bool {
	return v.Line == "" && len(v.NotChecked) == 0 && len(v.NotApplicable) == 0
}
