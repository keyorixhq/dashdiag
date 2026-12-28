package drilldown

import (
	"strings"
	"testing"
)

// FuzzParseProcStatComm fuzzes the /proc/<pid>/stat comm splitter. The comm
// (process name) is attacker-influenced: an unprivileged local process or a
// container workload chooses its own name, including embedded parens/spaces
// that the kernel does not escape. Invariant: never panic, and when ok==true
// the reported name must be a substring of the input (no fabricated bytes).
func FuzzParseProcStatComm(f *testing.F) {
	seeds := []string{
		"1234 (nginx) S 1 1234 1234 0 -1 0",
		"5678 (Web Content) R 1 5678 5678",
		"99 (weird (nested) name) S 1 99 99",
		"0 () S",
		"(",
		")",
		")(",
		"",
		"no parens here",
		"1 (\x00nul) S",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, stat string) {
		name, _, ok := parseProcStatComm(stat)
		if ok && !strings.Contains(stat, name) {
			t.Fatalf("comm %q not a substring of input %q", name, stat)
		}
	})
}

// FuzzParseMountFromMessage and FuzzParseUnitFromMessage fuzz the regex
// extractors that pull a mount path / unit name out of a human-readable insight
// message. Messages can echo attacker-influenced strings (mount paths, unit
// names from logs). Invariant: never panic; output is always a substring of the
// input (the extractors must not fabricate path/unit content).
func FuzzParseMountFromMessage(f *testing.F) {
	seeds := []string{
		"filesystem on /mnt/data is full",
		"on /",
		"on /weird path (with parens)",
		"no mount here",
		"on ",
		"",
		"on /\x00",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, msg string) {
		got := parseMountFromMessage(msg)
		// "/" is the documented default when nothing matches; otherwise the
		// result must come from the input.
		if got != "/" && !strings.Contains(msg, strings.TrimRight(got, "(")) {
			t.Fatalf("mount %q not derived from input %q", got, msg)
		}
	})
}

func FuzzParseUnitFromMessage(f *testing.F) {
	seeds := []string{
		"unit foo.service has failed",
		"unit a.b.c has",
		"unit  has",
		"no unit token",
		"unit",
		"",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, msg string) {
		got := parseUnitFromMessage(msg)
		if got != "" && !strings.Contains(msg, got) {
			t.Fatalf("unit %q not derived from input %q", got, msg)
		}
	})
}

// FuzzCollapseJournalRepeats: the collapsed tail never has more lines than
// asked for, every line it prints comes from the input (plus a repeat count),
// and parseUnitResult only ever returns plain tokens.
func FuzzCollapseJournalRepeats(f *testing.F) {
	f.Add("Dec 28 10:00:00 app[1]: same\nDec 28 10:00:01 app[2]: same\nDec 28 10:00:02 app[3]: other\n", 2)
	f.Add("Result=exit-code\nExecMainStatus=1\n", 1)
	f.Add("Result=\x1b[31m\nExecMainStatus=1;rm\n\r\n", 0)
	f.Fuzz(func(t *testing.T, out string, n int) {
		n %= 64
		got := collapseJournalRepeats(out, n)
		lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
		if got != "" && n > 0 && len(lines) > n {
			t.Fatalf("%d lines for n=%d", len(lines), n)
		}
		for _, l := range lines {
			if i := strings.LastIndex(l, "  (repeated "); i >= 0 {
				l = l[:i]
			}
			if !strings.Contains(out, l) {
				t.Fatalf("line %q not from the input", l)
			}
		}
		r, s := parseUnitResult(out)
		for _, v := range []string{r, s} {
			if v != "" && !isUnitShowToken(v) {
				t.Fatalf("parseUnitResult returned %q", v)
			}
		}
	})
}
