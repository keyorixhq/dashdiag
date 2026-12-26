package render

import (
	"encoding/json"
	"sort"
	"time"

	"go.yaml.in/yaml/v4"

	"github.com/keyorixhq/dashdiag/internal/analysis"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/runner"
	"github.com/keyorixhq/dashdiag/internal/version"
)

// JSONOutput is the stable public JSON contract for dsd health --json.
type JSONOutput struct {
	Hostname  string    `json:"hostname"`
	OS        string    `json:"os"`
	Timestamp time.Time `json:"timestamp"`
	Version   string    `json:"version"`
	// Verdict is the worst insight level ("CRIT" | "WARN" | "OK"), EXCEPT: if at
	// least one checks[] entry errored (Counts.Errored > 0) and the insight-only
	// verdict would otherwise read "OK", Verdict is forced to "WARN" instead —
	// see buildOutput. A collector that failed outright typically produces only
	// an INFO "couldn't measure" insight (which never raises verdict on its
	// own), so without this a run where every collector errored still reported
	// "OK" to a consumer branching on `jq -r .verdict` alone
	// (internal-render-03-04). A genuine CRIT/WARN insight already explains
	// itself and is left untouched.
	Verdict  string        `json:"verdict"`
	Counts   JSONCounts    `json:"counts"` // insight tallies by level
	Checks   []JSONCheck   `json:"checks"`
	Insights []JSONInsight `json:"insights"`
	// TopCatch is the single most salient finding this run — see
	// ComputeTopCatch. Additive: the key is always present but its value is
	// null (not omitted) when there is no CRIT/WARN, so a consumer checking
	// for the key's existence always finds it, and one ignoring it is
	// unaffected. Computed from analysis.Correlate(insights) — the
	// insights-only correlation rules; a handful of time-aware
	// analysis.CorrelateDeep rules (raw OOM/Docker event timing, IO
	// device/process attribution) are unavailable here and only affect the
	// human-rendered `dsd health` line, which has the full deep correlation
	// set.
	TopCatch *TopCatch `json:"top_catch"`
	// Coverage says how much of the host was actually looked at: how many checks
	// ran, how many were not checked (and why) and how many had nothing to check.
	// Additive (DD-COVERAGE-1); verdict and status are unchanged. See
	// JSONCoverage and COMPATIBILITY.md.
	Coverage JSONCoverage `json:"coverage"`
	// Demo is true only in `dsd demo --json`, marking simulated data that is not
	// this host. Additive, omitempty: absent from `dsd health --json` (and every
	// other producer), so consumers validating against the frozen schema see no
	// change there.
	Demo bool `json:"demo,omitempty" yaml:"demo,omitempty"`
}

// JSONCoverage is the run-level coverage summary: the same numbers the
// terminal summary line prints. Per-check coverage is on checks[].
type JSONCoverage struct {
	// Checked counts the checks that ran, including partially checked ones.
	Checked int `json:"checked"`
	// NotChecked counts what was not looked at: whole checks that did not run
	// plus the sub-checks a partially checked one could not read.
	NotChecked int `json:"not_checked"`
	// NotApplicable counts the collectors with nothing to check on this host.
	// They are omitted from checks[] and listed in NotApplicableChecks.
	NotApplicable int `json:"not_applicable"`
	// Partial is how many of Checked ran only partly (have not_checked_subchecks).
	Partial int `json:"partial,omitempty" yaml:"partial,omitempty"`
	// NotCheckedReasons counts NotChecked by coverage_reason.
	NotCheckedReasons map[string]int `json:"not_checked_reasons,omitempty" yaml:"not_checked_reasons,omitempty"`
	// NotApplicableChecks names the not-applicable collectors with their reason.
	NotApplicableChecks []JSONNotApplicable `json:"not_applicable_checks,omitempty" yaml:"not_applicable_checks,omitempty"`
}

// JSONNotApplicable is one collector with nothing to check on this host.
type JSONNotApplicable struct {
	Name           string `json:"name"`
	CoverageReason string `json:"coverage_reason" yaml:"coverage_reason"`
}

// JSONCounts tallies insights by level so a consumer can branch without
// iterating .insights (e.g. `jq -r .verdict`, `jq '.counts.crit'`). Mirrors the
// process exit code (CRIT->2, WARN->1, OK->0).
type JSONCounts struct {
	Crit int `json:"crit"`
	Warn int `json:"warn"`
	Info int `json:"info"`
	// Errored is the number of checks[] entries with status "ERROR" (the
	// collector itself failed to run — r.Err != nil). internal-render-03-04:
	// Verdict/Crit/Warn/Info are derived purely from insight levels, and a
	// failed collector typically produces only an INFO-level "couldn't
	// measure" insight (never raising Verdict), so a machine consumer
	// branching on Verdict/Counts alone had no way to see that some checks
	// didn't run at all — the per-check "ERROR" status was only visible by
	// iterating checks[]. Additive, omitempty: existing consumers validating
	// against the frozen schema are unaffected when it's zero.
	Errored int `json:"errored,omitempty"`
	// Unverified is the number of insights with Unverified=true — a check
	// that RAN without error but could not determine the thing it checks
	// (permission denied, an unreadable file, a read that failed mid-parse).
	// This is distinct from Errored: the collector succeeded, one specific
	// measurement inside it didn't. Its Level is usually a downgraded INFO,
	// which (like Errored) never raises Verdict/Crit/Warn on its own — see
	// buildOutput's verdict-floor logic, which forces Verdict to at least
	// WARN when this is nonzero and would otherwise read OK. Additive,
	// omitempty.
	Unverified int `json:"unverified,omitempty"`
	// NeedsRoot is how many of the Unverified insights could only be read as
	// root on a non-root run. They stay inside Unverified (the count is
	// truthful) but do not floor the verdict. Additive, omitempty.
	NeedsRoot int `json:"needs_root,omitempty" yaml:"needs_root,omitempty"`
}

type JSONCheck struct {
	Name     string `json:"name"`
	Status   string `json:"status"`
	Inline   string `json:"inline,omitempty"`
	Duration string `json:"duration,omitempty"`
	Error    string `json:"error,omitempty"`
	Raw      any    `json:"raw,omitempty"`
	// Coverage is "checked" or "not_checked" (see models.Coverage*); a
	// not-applicable collector is not in checks[] at all (JSONCoverage lists it).
	// CoverageReason is why it was not checked; NotCheckedSubchecks is what a
	// partially checked check could not read. Additive; status is unchanged.
	Coverage            string            `json:"coverage" yaml:"coverage"`
	CoverageReason      string            `json:"coverage_reason,omitempty" yaml:"coverage_reason,omitempty"`
	NotCheckedSubchecks []models.SubCheck `json:"not_checked_subchecks,omitempty" yaml:"not_checked_subchecks,omitempty"`
}

type JSONInsight struct {
	Check   string          `json:"check"`
	Level   string          `json:"level"`
	Message string          `json:"message"`
	Hints   []string        `json:"hints,omitempty"`
	Details *models.Details `json:"details,omitempty"`
	// Unverified marks an insight whose Level reflects a downgrade because
	// the underlying data could NOT be read/measured this run — not a
	// genuine "nothing wrong here" finding. See models.Insight.Unverified.
	// Additive, omitempty: existing consumers validating against the frozen
	// schema are unaffected when it's false/absent.
	Unverified bool `json:"unverified,omitempty"`
	// NeedsRoot: the unverified insight is root-only on this non-root run. See
	// models.Insight.NeedsRoot. Additive, omitempty.
	NeedsRoot bool `json:"needs_root,omitempty" yaml:"needs_root,omitempty"`
	// UnverifiedReason: why the unverified insight could not look. See
	// models.Insight.UnverifiedReason. Additive, omitempty.
	UnverifiedReason string `json:"unverified_reason,omitempty" yaml:"unverified_reason,omitempty"`
}

// RenderJSON emits the machine-readable health document for `dsd health --json`
// and the MCP dsd_health payload.
//
// TERMINAL SAFETY (DL1 §3 #2 / DH1 decision): unlike the human funnels
// (markdown/share/post-mortem), this format deliberately preserves host-derived
// bytes verbatim — it is consumed programmatically, and a JSON consumer expects
// the exact field values. encoding/json escapes every byte < 0x20 as \uXXXX (so
// a raw ESC/CSI introducer can never survive) and guarantees valid UTF-8, but it
// does NOT escape DEL (U+007F) or the UTF-8-encoded C1 controls (U+0080–U+009F).
// A C1 0x9B is a CSI introducer, so **raw `dsd health --json` output is not safe
// to cat directly to a terminal** — pipe it through a sanitizer (or `jq`, which
// re-escapes) before display. The machine format is intentionally left unchanged
// here: escaping 0x7F/C1 would be a byte-level change to a format other tools
// compare, for a defense-in-depth gap whose real fix is sanitizing at the human
// render funnels (which DH1 did). The in-tree oracle assertJSONTerminalSafe holds
// JSON only to the property encoding/json actually guarantees (valid UTF-8, no
// raw ESC); the DEL/C1 passthrough is documented, not asserted.
func RenderJSON(results []runner.Result, insights []models.Insight) ([]byte, error) {
	return json.MarshalIndent(buildOutput(results, insights), "", "  ")
}

// BuildJSONOutput returns the same structured value RenderJSON marshals, for
// callers that need to adjust the value before marshalling (e.g. `dsd demo`
// sets Demo) without re-deriving it from results/insights or round-tripping
// through JSON bytes.
func BuildJSONOutput(results []runner.Result, insights []models.Insight) JSONOutput {
	return buildOutput(results, insights)
}

func RenderYAML(results []runner.Result, insights []models.Insight) ([]byte, error) {
	out := buildOutput(results, insights)
	return yaml.Marshal(out)
}

func buildOutput(results []runner.Result, insights []models.Insight) JSONOutput {
	hostname := platform.Hostname() // honors the replay identity override

	cov := Coverage(results, insights)
	covByName := make(map[string]models.CheckCoverage, len(cov.Checks))
	for _, cc := range cov.Checks {
		covByName[cc.Name] = cc
	}

	resultNames := make([]string, 0, len(results))
	for _, r := range results {
		resultNames = append(resultNames, r.Name)
	}
	insightOwners := make([]string, len(insights))
	for i, ins := range insights {
		insightOwners[i] = insightOwner(ins.Check, resultNames)
	}

	checks := make([]JSONCheck, 0, len(results))
	for _, r := range results {
		// Keep the JSON/YAML contract consistent with live health and --report
		// (baseline.BuildSnapshot): a collector that gated itself off (nil data,
		// no error) or reports itself not-applicable (Available=false) with no
		// insight is absent. Emitting it as a phantom "OK" check — e.g.
		// {"name":"Launchd","status":"OK","raw":null} on Linux — is the same noise
		// #129/#131 removed from the other surfaces. Errors are always kept.
		if covByName[r.Name].Coverage == models.CoverageNotApplicable {
			continue
		}
		c := JSONCheck{
			Name:     r.Name,
			Status:   "OK",
			Duration: r.Duration.String(),
			Raw:      r.Data,
			Inline:   inlineData(r), // pre-rendered for dsd capture
		}
		if r.Err != nil {
			c.Status = "ERROR"
			c.Error = r.Err.Error()
		} else {
			// The worst level over the collector's own insights and its
			// subsystems' ("Name /x", "Name/x"), INFO above OK: the snapshot
			// formats report the same worst level, so a collector has one status
			// in every format. An insight belongs to one collector only (the
			// exact name, else the longest name that qualifies it), so the
			// disclosure of "DNS resolver" does not change the status of "DNS".
			for i, ins := range insights {
				if insightOwners[i] != r.Name {
					continue
				}
				if severityOrder(ins.Level) > severityOrder(c.Status) || (c.Status == "OK" && ins.Level == "INFO") {
					c.Status = ins.Level
				}
			}
		}
		cc := covByName[r.Name]
		c.Coverage, c.CoverageReason, c.NotCheckedSubchecks = cc.Coverage, cc.Reason, cc.NotCheckedSubchecks
		checks = append(checks, c)
	}

	jsonInsights := make([]JSONInsight, 0)
	for _, ins := range insights {
		if ins.Level == "OK" {
			continue
		}
		jsonInsights = append(jsonInsights, JSONInsight{
			Check:      ins.Check,
			Level:      ins.Level,
			Message:    ins.Message,
			Hints:      ins.Hints, // all hints, not just first
			Details:    ins.Details,
			Unverified: ins.Unverified,
			NeedsRoot:  ins.NeedsRoot,

			UnverifiedReason: ins.UnverifiedReason,
		})
	}

	// Stable ordering so `dsd health --json`, `dsd capture`, and `dsd replay`
	// produce byte-stable, diffable artifacts — collectors complete in
	// nondeterministic order, which otherwise shuffles these arrays run to run
	// (TRIAGE §I). Checks by name; insights worst-first then alphabetical, matching
	// the human renderer (report.go). The human path does its own sort, so this
	// only affects the machine-consumed JSON/YAML surface.
	sort.SliceStable(checks, func(i, j int) bool { return checks[i].Name < checks[j].Name })
	sort.SliceStable(jsonInsights, func(i, j int) bool {
		a, b := jsonInsights[i], jsonInsights[j]
		if oa, ob := severityOrder(a.Level), severityOrder(b.Level); oa != ob {
			return oa > ob // CRIT before WARN before INFO
		}
		if a.Check != b.Check {
			return a.Check < b.Check
		}
		return a.Message < b.Message
	})

	// One verdict for every output (verdict.go): worst of CRIT/WARN, floored at
	// WARN when a collector errored (internal-render-03-04) or an insight is
	// Unverified (C1/C2). WARN is the closed enum's (schema/dsd-output.json)
	// best fit for "not confirmed healthy" without overstating severity.
	v := Verdict(results, insights)
	verdict := v.Level
	counts := JSONCounts{Crit: v.Crit, Warn: v.Warn, Info: v.Info, Errored: v.Errored, Unverified: v.Unverified, NeedsRoot: v.NeedsRoot}

	return JSONOutput{
		Hostname:  hostname,
		OS:        platform.OSPrettyName(),
		Timestamp: time.Now().UTC(),
		Version:   version.Version,
		Verdict:   verdict,
		Counts:    counts,
		Checks:    checks,
		Insights:  jsonInsights,
		TopCatch:  ComputeTopCatch(insights, analysis.Correlate(insights)),
		Coverage:  jsonCoverage(&cov),
	}
}

func jsonCoverage(s *models.CoverageSummary) JSONCoverage {
	jc := JSONCoverage{
		Checked: s.Checked, NotChecked: s.NotChecked, NotApplicable: s.NotApplicable,
		Partial: s.Partial, NotCheckedReasons: s.Reasons,
	}
	for _, na := range NotApplicableChecks(s) {
		jc.NotApplicableChecks = append(jc.NotApplicableChecks, JSONNotApplicable{Name: na.Name, CoverageReason: na.Reason})
	}
	return jc
}
