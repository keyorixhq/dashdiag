package analysis

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/keyorixhq/dashdiag/internal/models"
)

const (
	// FailedUnitGroupMin is the number of plain failed units from which the
	// text views print one grouped finding instead of one finding per unit.
	// One or two failed units keep their own lines: each still has a short
	// message, its own copy-paste hints and its journal block, and two lines do
	// not bury the rest of the summary. From three on the summary is mostly
	// identical "unit X has failed" lines with identical hints.
	FailedUnitGroupMin = 3
	// failedUnitGroupShown is how many unit names the grouped message lists
	// before "... (+N more)"; `systemctl --failed` (the first hint) lists all.
	failedUnitGroupShown = 5
)

// plainFailedUnitRe matches the generic message failedUnitInsight writes for a
// unit with no special handling, and nothing else.
var plainFailedUnitRe = regexp.MustCompile(`^unit (\S+) has failed$`)

// plainFailedUnit returns the unit of a generic failed-unit insight. A unit
// with its own text (boot filesystem units, zfs-import with no pools), a unit a
// rule reads by name (D-Bus for the D-Bus cascade, mdmonitor for the RAID
// rebuild softening, kdump for the kdump dedupe), a zfs-import unit, or an
// insight a later step changed (other level, other message, unverified) is not
// plain and keeps its own finding.
func plainFailedUnit(ins models.Insight) (string, bool) {
	if ins.Check != "Systemd" || ins.Level != "CRIT" || ins.Unverified || ins.NeedsRoot {
		return "", false
	}
	m := plainFailedUnitRe.FindStringSubmatch(ins.Message)
	if m == nil {
		return "", false
	}
	unit := m[1]
	if isBootFilesystemUnit(unit) || isZFSImportUnit(unit) || ruleReadsUnit(unit) {
		return "", false
	}
	return unit, true
}

// ruleReadsUnit reports units a correlation or dedupe rule finds by name in a
// Systemd insight; folding them into a group would hide them from the reader
// of the text, while the rule itself still sees the per-unit insight.
func ruleReadsUnit(unit string) bool {
	base := strings.TrimSuffix(unit, ".service")
	return base == "dbus" || base == "dbus-broker" ||
		strings.Contains(unit, "mdmonitor") || strings.Contains(unit, "kdump")
}

// isTransientRunUnit reports a unit systemd-run created (run-u123.service,
// run-r1a2b.scope): an ad-hoc job, usually less telling than a named unit.
func isTransientRunUnit(unit string) bool {
	return strings.HasPrefix(unit, "run-u") || strings.HasPrefix(unit, "run-r")
}

// GroupFailedUnits returns insights with the plain failed-unit findings
// replaced by one grouped finding when there are at least FailedUnitGroupMin of
// them: "14 units have failed: a, b, c, d, e, ... (+9 more)", with one set of
// hints. The group takes the place of the first plain unit; every other insight
// keeps its position. Below the threshold, or with nothing to group, the input
// slice is returned unchanged. The input is never modified.
//
// This is for the text views only (terminal, share text, reports). JSON keeps
// one insight per unit, and so do the rules, the baseline, diff, story and the
// Nagios and metric outputs: they match or count single units.
func GroupFailedUnits(insights []models.Insight) []models.Insight {
	var named, transient []string
	var first = -1
	var details *models.Details
	selinux := false
	for i, ins := range insights {
		unit, ok := plainFailedUnit(ins)
		if !ok {
			continue
		}
		if first < 0 {
			first = i
		}
		if isTransientRunUnit(unit) {
			transient = append(transient, unit)
		} else {
			named = append(named, unit)
			if details == nil {
				details = ins.Details
			}
		}
		for _, h := range ins.Hints {
			if strings.HasPrefix(h, "note: SELinux is enforcing") {
				selinux = true
			}
		}
	}
	units := append(named, transient...)
	if len(units) < FailedUnitGroupMin {
		return insights
	}
	if details == nil {
		// Only transient units: show the journal of the first one.
		for _, ins := range insights {
			if u, ok := plainFailedUnit(ins); ok && u == units[0] {
				details = ins.Details
				break
			}
		}
	}

	shown := units
	more := 0
	if len(shown) > failedUnitGroupShown {
		shown, more = units[:failedUnitGroupShown], len(units)-failedUnitGroupShown
	}
	msg := fmt.Sprintf("%d units have failed: %s", len(units), strings.Join(shown, ", "))
	if more > 0 {
		msg += fmt.Sprintf(", ... (+%d more)", more)
	}

	// Unit names are attacker-influenced (systemd-run --unit=<name>): the
	// example unit in the copy-paste hint passes the same check as the
	// per-unit hints, or the hint shows a placeholder.
	example := "<unit>"
	for _, u := range units {
		if looksLikeSafeToken(u) {
			example = u
			break
		}
	}
	hints := []string{
		"to inspect: systemctl --failed",
		fmt.Sprintf("to inspect: journalctl -u %s -n 50", example),
	}
	if selinux {
		hints = append(hints,
			"note: SELinux is enforcing — check AVC denials if permissions look correct",
			"to check SELinux: ausearch -m avc -ts recent")
	}
	group := insight("CRIT", "Systemd", msg, hints)
	group.Details = details

	out := make([]models.Insight, 0, len(insights)-len(units)+1)
	for i, ins := range insights {
		if i == first {
			out = append(out, group)
			continue
		}
		if _, ok := plainFailedUnit(ins); ok {
			continue
		}
		out = append(out, ins)
	}
	return out
}
