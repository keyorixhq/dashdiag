package drilldown

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"github.com/keyorixhq/dashdiag/internal/models"
)

const (
	// journalReadFactor: FailedUnitLogs reads this many times the lines it
	// shows, so a message systemd repeated many times collapses into one line
	// with a count instead of pushing every different line out of the tail.
	journalReadFactor = 5
	// journalReadMax bounds that read whatever lines the caller asks for.
	journalReadMax = 200
	// unitShowValueMax bounds a Result/ExecMainStatus value copied into Details
	// (both are short systemd tokens; anything longer is not one).
	unitShowValueMax = 64
)

// KV keys of the unit state FailedUnitLogs adds next to the journal tail.
const (
	kvUnitResult = "result"
	kvExitStatus = "exit_status"
)

// FailedUnitLogs fetches the last n log lines for a failed systemd unit, with
// repeated messages collapsed (see collapseJournalRepeats), plus the unit's
// systemd Result and ExecMainStatus: the real failure is often older than the
// last lines (a restart loop, or a unit that logged nothing when it died), and
// those two fields still say how it ended.
func FailedUnitLogs(ctx context.Context, unit string, lines int) (*models.Details, error) {
	if runtime.GOOS == "darwin" || unit == "" {
		return nil, nil
	}
	// lookPath (not exec.LookPath) — the package-level var so tests can swap it,
	// same seam every other drilldown file uses (see swapLookPath).
	if _, err := lookPath("journalctl"); err != nil {
		return nil, nil //nolint:nilerr // no journald on this host: nothing to report, not a gap (the caller treats nil Details as absent)
	}

	read := min(lines*journalReadFactor, journalReadMax)
	out, err := runCmd(ctx, "journalctl", "-u", unit,
		fmt.Sprintf("-n%d", read), "--no-pager", "--output=short", "--no-hostname")
	if err != nil {
		// A genuinely logless unit and a permission-denied journal read (reading
		// the system journal needs root or `systemd-journal` group membership)
		// both hit this branch; distinguishing them from stdout alone isn't
		// possible (runCmd captures only stdout), but non-root is the common
		// real-world case, so surface an honest caveat instead of silently
		// implying "no journal entries" when we simply couldn't read it.
		if os.Geteuid() != 0 {
			// unit is concatenated raw into Title/Note with no validation at
			// this layer; strip control/ANSI-escape bytes as defense-in-depth
			// regardless of how well-behaved the current caller is.
			return sanitizeDetails(&models.Details{
				Type:  logTailType,
				Title: "Recent journal output for " + unit,
				KV:    unitState(ctx, unit, nil),
				Note:  "could not read the journal for " + unit + " (needs root or systemd-journal group membership)",
			}), nil
		}
		return nil, nil
	}

	// out is the raw journalctl log text, and unit reaches Title above — both
	// are attacker-influenceable; strip control/ANSI-escape bytes before this
	// reaches the rendered log_tail (sanitizeDetails keeps the line breaks).
	return sanitizeDetails(&models.Details{
		Type:  logTailType,
		Title: "Recent journal output for " + unit,
		KV:    unitState(ctx, unit, map[string]string{logTailType: collapseJournalRepeats(out, lines)}),
	}), nil
}

// unitState adds the unit's Result and ExecMainStatus to kv with one bounded
// `systemctl show` call. Nothing is added when the call fails or returns
// neither field; kv is returned as is (possibly nil).
func unitState(ctx context.Context, unit string, kv map[string]string) map[string]string {
	// "--" so a unit name that starts with "-" is never read as an option.
	out, err := runCmd(ctx, "systemctl", "show", "-p", "Result,ExecMainStatus", "--", unit)
	if err != nil {
		return kv
	}
	result, status := parseUnitResult(out)
	if result == "" && status == "" {
		return kv
	}
	if kv == nil {
		kv = map[string]string{}
	}
	if result != "" {
		kv[kvUnitResult] = result
	}
	if status != "" {
		kv[kvExitStatus] = status
	}
	return kv
}

// parseUnitResult reads Result= and ExecMainStatus= from `systemctl show -p
// Result,ExecMainStatus` output. A value that is empty, longer than
// unitShowValueMax or not a plain token (letters, digits, '-', '_') is dropped:
// it is not one systemd writes.
func parseUnitResult(out string) (result, status string) {
	for line := range strings.SplitSeq(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || !isUnitShowToken(v) {
			continue
		}
		switch k {
		case "Result":
			result = v
		case "ExecMainStatus":
			status = v
		}
	}
	return result, status
}

func isUnitShowToken(v string) bool {
	if v == "" || len(v) > unitShowValueMax {
		return false
	}
	for _, r := range v {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

// journalStampRe matches the timestamp journalctl --output=short starts every
// line with ("Dec 28 10:00:01 "), and journalPIDRe the "[pid]" after the
// syslog identifier that follows it.
var (
	journalStampRe = regexp.MustCompile(`^[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2} `)
	journalPIDRe   = regexp.MustCompile(`^([^\s\[:]+)\[\d+\]:`)
)

// journalRepeatKey is what two journal lines must share to count as the same
// message: the line without its timestamp and without the pid (a restart loop
// logs the same text from a new pid every time).
func journalRepeatKey(line string) string {
	rest := journalStampRe.ReplaceAllString(line, "")
	return journalPIDRe.ReplaceAllString(rest, "$1:")
}

// collapseJournalRepeats turns a journal tail into at most n lines in which
// every distinct message appears once: the latest copy of it, in the order of
// those latest copies, followed by "(repeated N times)" when it occurred more
// than once. systemd often logs one warning for a unit over and over; without
// this the tail is n copies of it and the line that says why the unit failed
// is pushed out. Empty lines are dropped.
func collapseJournalRepeats(out string, n int) string {
	type entry struct {
		line  string
		count int
		last  int
	}
	var entries []*entry
	byKey := map[string]*entry{}
	i := 0
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		k := journalRepeatKey(line)
		if e, ok := byKey[k]; ok {
			e.line, e.last = line, i
			e.count++
		} else {
			e := &entry{line: line, count: 1, last: i}
			byKey[k] = e
			entries = append(entries, e)
		}
		i++
	}
	sort.SliceStable(entries, func(a, b int) bool { return entries[a].last < entries[b].last })
	if n > 0 && len(entries) > n {
		entries = entries[len(entries)-n:]
	}
	var b strings.Builder
	for _, e := range entries {
		b.WriteString(e.line)
		if e.count > 1 {
			fmt.Fprintf(&b, "  (repeated %d times)", e.count)
		}
		b.WriteByte('\n')
	}
	return b.String()
}
