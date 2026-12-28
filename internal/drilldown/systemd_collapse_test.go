package drilldown

import (
	"fmt"
	"strings"
	"testing"
)

// TestCollapseJournalRepeats: a tail that is one systemd warning repeated
// keeps the older line that says why the unit failed, prints the warning once
// with its count, and counts a restart loop's copies from new pids as one.
func TestCollapseJournalRepeats(t *testing.T) {
	var b strings.Builder
	b.WriteString("Dec 28 10:00:00 app[100]: fatal: cannot bind :8080\n")
	b.WriteString("Dec 28 10:00:00 systemd[1]: app.service: Main process exited, code=exited, status=1/FAILURE\n")
	for i := range 30 {
		fmt.Fprintf(&b, "Dec 28 10:00:%02d systemd[1]: app.service: Start request repeated too quickly.\n", i+1)
	}
	got := collapseJournalRepeats(b.String(), 20)
	want := "Dec 28 10:00:00 app[100]: fatal: cannot bind :8080\n" +
		"Dec 28 10:00:00 systemd[1]: app.service: Main process exited, code=exited, status=1/FAILURE\n" +
		"Dec 28 10:00:30 systemd[1]: app.service: Start request repeated too quickly.  (repeated 30 times)\n"
	if got != want {
		t.Errorf("collapsed tail:\n%s\nwant:\n%s", got, want)
	}

	loop := "Dec 28 10:00:00 app[1]: boom\nDec 28 10:00:01 app[2]: boom\nDec 28 10:00:02 app[3]: boom\n"
	if got := collapseJournalRepeats(loop, 20); got != "Dec 28 10:00:02 app[3]: boom  (repeated 3 times)\n" {
		t.Errorf("restart loop: %q", got)
	}
}

// TestCollapseJournalRepeatsDoesNotFire: distinct lines stay as they are, in
// order, and the tail is still cut to the last n.
func TestCollapseJournalRepeatsDoesNotFire(t *testing.T) {
	in := "Dec 28 10:00:00 a[1]: one\nDec 28 10:00:01 a[1]: two\nDec 28 10:00:02 a[1]: three\n"
	if got := collapseJournalRepeats(in, 20); got != in {
		t.Errorf("distinct lines changed: %q", got)
	}
	if got := collapseJournalRepeats(in, 2); got != "Dec 28 10:00:01 a[1]: two\nDec 28 10:00:02 a[1]: three\n" {
		t.Errorf("cut to 2: %q", got)
	}
	if got := collapseJournalRepeats("-- No entries --\n", 20); got != "-- No entries --\n" {
		t.Errorf("marker line: %q", got)
	}
}

func TestParseUnitResult(t *testing.T) {
	r, s := parseUnitResult("Result=exit-code\nExecMainStatus=203\n")
	if r != "exit-code" || s != "203" {
		t.Errorf("got %q/%q", r, s)
	}
	// Values systemd never writes are dropped, not shown.
	r, s = parseUnitResult("Result=\x1b]0;x\x07\nExecMainStatus=1; rm -rf /\n")
	if r != "" || s != "" {
		t.Errorf("hostile values kept: %q/%q", r, s)
	}
	if r, s = parseUnitResult(""); r != "" || s != "" {
		t.Errorf("empty: %q/%q", r, s)
	}
}
