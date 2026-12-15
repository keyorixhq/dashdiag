package render

import (
	"fmt"
	"strings"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

// nagiosText makes a host-influenced check name safe to place in a Nagios plugin
// status line. SanitizeControl strips control/ANSI-escape and bidi bytes — among
// them the '\n' that would otherwise forge an extra plugin line and the ESC that
// a dashboard rendering the status would execute; '|', the plugin-spec separator
// between status text and perfdata, is then replaced with '/' so a crafted name
// cannot inject or truncate perfdata (the same '|' handling nagiosCoverage
// already applies). DL1 §3 finding #5.
func nagiosText(name string) string {
	return strings.ReplaceAll(output.SanitizeControl(name), "|", "/")
}

// NagiosLine renders a single monitoring-plugin status line for
// `dsd health --nagios`, plus the matching exit code. It follows the Nagios
// plugin output spec ("<SERVICE> <STATUS> - <text>", exit 0/1/2/3) that
// Icinga, check_mk, Sensu and Naemon all consume — and which dsd's own exit
// codes already match (0 OK, 1 WARNING, 2 CRITICAL). This lets dsd drop straight
// into an existing monitoring setup as a check command, no wrapper script.
//
// Each affected subsystem is named once at its worst level (a CRIT subsystem is
// not also listed under warnings). UNKNOWN (3) is not produced here — a failed
// run surfaces as an error from the command, not a health verdict.
func NagiosLine(results []runner.Result, insights []models.Insight) (string, int) {
	line, code := nagiosStatus(results, insights)
	return line + nagiosCoverage(Coverage(results, insights)), code
}

// nagiosCoverage is the plugin-spec tail after the status text: perfdata
// (`| checked=N not_checked=M not_applicable=K`) and, as long text on the lines
// after it, what was not looked at, so a monitor can graph and alert on
// coverage as well as read it.
func nagiosCoverage(cov models.CoverageSummary) string {
	tail := fmt.Sprintf(" | checked=%d not_checked=%d not_applicable=%d", cov.Checked, cov.NotChecked, cov.NotApplicable)
	for _, it := range NotCheckedItems(&cov) {
		// it.Check is a host-influenced check name: convert embedded newlines to
		// spaces (keep the words on this NOT CHECKED line), then strip
		// control/ANSI/bidi bytes, then map '|' → '/' (perfdata separator). DL1 #5.
		safeCheck := strings.ReplaceAll(output.SanitizeControl(strings.ReplaceAll(it.Check, "\n", " ")), "|", "/")
		tail += fmt.Sprintf("\nNOT CHECKED: %s (%s", safeCheck, strings.ReplaceAll(it.Reason, "_", " "))
		if act := it.Action(); act != "" {
			tail += ", " + act
		}
		tail += ")"
	}
	return tail
}

func nagiosStatus(results []runner.Result, insights []models.Insight) (string, int) {
	var crit, warn []string
	critSeen := map[string]bool{}
	warnSeen := map[string]bool{}
	for _, ins := range insights {
		if ins.Level == "CRIT" && !critSeen[ins.Check] {
			critSeen[ins.Check] = true
			crit = append(crit, nagiosText(ins.Check))
		}
	}
	for _, ins := range insights {
		if ins.Level == "WARN" && !critSeen[ins.Check] && !warnSeen[ins.Check] {
			warnSeen[ins.Check] = true
			warn = append(warn, nagiosText(ins.Check))
		}
	}

	// internal-render-03-03: a collector that errors (r.Err != nil) never becomes
	// a CRIT/WARN insight — ApplyThresholds only emits an INFO "check could not
	// run" disclosure for it (see internal/analysis), which every OTHER renderer
	// (the live table, --report, --report-html) already accounts for. This
	// renderer only ever inspected `insights` for CRIT/WARN, so a run where every
	// collector failed (nothing to derive a finding from, hence zero CRIT/WARN)
	// still printed a clean "DASHDIAG OK" line to Icinga/Nagios/
	// check_mk — the exact false-OK a monitoring plugin must never emit.
	var failed []string
	failedSeen := map[string]bool{}
	for _, r := range results {
		if r.Err != nil && !failedSeen[nagiosText(r.Name)] {
			failedSeen[nagiosText(r.Name)] = true
			failed = append(failed, nagiosText(r.Name))
		}
	}

	// C1: the same false-OK shape, a different source — a collector can run
	// WITHOUT error and still be unable to determine the specific thing it
	// checks (C2: /dev/kmsg unreadable for a reason other than non-root).
	// That produces an Unverified insight, not a Result.Err, so the failed[]
	// loop above never sees it. Insights already at CRIT/WARN are excluded —
	// they're already counted in crit[]/warn[] above and must not be
	// double-listed here.
	//
	// F07: one check can appear in failed[] (collector error) AND here (its
	// Unverified insight); a shared seen-set keeps it listed and counted once.
	var unverified []string
	for _, ins := range insights {
		if ins.Unverified && !ins.NeedsRoot && ins.Level != "CRIT" && ins.Level != "WARN" && !failedSeen[nagiosText(ins.Check)] {
			failedSeen[nagiosText(ins.Check)] = true
			unverified = append(unverified, nagiosText(ins.Check))
		}
	}

	// The level comes from Verdict (the one derivation every output shares);
	// the lists above only name WHICH checks to print.
	v := Verdict(results, insights)
	switch {
	case v.Level == "CRIT":
		detail := fmt.Sprintf("%d critical", len(crit))
		if len(warn) > 0 {
			detail += fmt.Sprintf(", %d warning", len(warn))
		}
		if n := len(failed) + len(unverified); n > 0 {
			detail += fmt.Sprintf(", %d check(s) failed to run", n)
		}
		all := append(append([]string{}, crit...), warn...)
		all = append(all, failed...)
		all = append(all, unverified...)
		return fmt.Sprintf("DASHDIAG CRITICAL - %s: %s", detail, strings.Join(all, ", ")), 2
	case v.Warn > 0:
		detail := fmt.Sprintf("%d warning", len(warn))
		all := append([]string{}, warn...)
		if n := len(failed) + len(unverified); n > 0 {
			detail += fmt.Sprintf(", %d check(s) failed to run", n)
			all = append(all, failed...)
			all = append(all, unverified...)
		}
		return fmt.Sprintf("DASHDIAG WARNING - %s: %s", detail, strings.Join(all, ", ")), 1
	case v.Level == "WARN":
		all := append(append([]string{}, failed...), unverified...)
		return fmt.Sprintf("DASHDIAG WARNING - %d check(s) failed to run: %s", len(all), strings.Join(all, ", ")), 1
	default:
		return v.NagiosOK(), v.ExitCode()
	}
}
