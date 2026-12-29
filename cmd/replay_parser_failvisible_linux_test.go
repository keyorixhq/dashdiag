//go:build linux

package cmd

// DDPARSE-1 — parsers must fail visibly. Three oracles over the replay path
// (source.Replay via replayBundle), one shared rule: for a non-empty recorded
// output a collector must either extract data or surface an "unparsed/unknown"
// result for that check; it must never turn "I understood nothing" into an
// all-clear. See docs/fuzzing/parser-fail-visible.md.
//
//	oracle 2  NO-SILENT-ZERO      non-empty text of another shape, zero records
//	                              extracted => the check must be visibly unknown
//	oracle 3  PREFIX MONOTONICITY every prefix of a golden output is never
//	                              better than the full output, or visibly unknown
//	oracle 4  FORMAT VARIANTS     verdict-neutral rewrites keep the verdict, or
//	                              the result is visibly unparsed
//
// (Numbering follows the task list: item 2, 3, 4.) The seams are the ones the
// whole-bundle harness already wires (buildBundleFrom); each seam names the
// recorded text it controls, how to read "records extracted" from the collector
// data, and which insight checks belong to it.

import (
	"fmt"
	"sort"
	"strings"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

// pfvSeam is one recorded output under test.
type pfvSeam struct {
	name   string
	checks []string // insight Check names that report on this seam
	golden string   // recorded text; set(golden) is the reference run
	// set places text as the seam's recorded output in c.
	set func(c *seamContent, text string)
	// records is how many records the parser extracted; -1 = not decidable.
	records func([]runner.Result) int
	// results names the runner.Result whose Err/NotRecorded counts as "unknown".
	results []string
	// run, when set, replaces the replay pipeline (planted parsers for the red
	// proofs); nil means the real collectors via replayBundle.
	run func(text string) pfvVerdict
}

func pfvSeams() []pfvSeam {
	return []pfvSeam{
		{
			name: "dnf-advisory", checks: []string{"Packages"}, results: []string{"Packages"},
			golden: dnfBaselineLine1 + "\n" + dnfBaselineLine2,
			set:    func(c *seamContent, s string) { c.dnfLine1, c.dnfLine2 = s, "" },
			records: func(r []runner.Result) int {
				if x := findResult(r, "Packages"); x != nil {
					if i, ok := x.Data.(*models.PackagesInfo); ok && i != nil {
						return i.SecurityUpdates
					}
				}
				return 0
			},
		},
		{
			name: "thermal-zone", checks: []string{"CPU Thermal", "Thermal"}, results: []string{"CPU Thermal"},
			golden: "99000",
			set:    func(c *seamContent, s string) { c.thermalZone0, c.thermalZone1 = s, s },
			records: func(r []runner.Result) int {
				if thermalProducedData(r) {
					return 1
				}
				return 0
			},
		},
		{
			name: "edac-ce-count", checks: []string{"Memory"}, results: []string{"Memory"},
			golden: "99999",
			set:    func(c *seamContent, s string) { c.edacMC0CE, c.edacMC1CE = s, s },
			records: func(r []runner.Result) int {
				if x := findResult(r, "Memory"); x != nil {
					if i, ok := x.Data.(*models.MemoryInfo); ok && i != nil {
						return int(i.CorrectedErrors)
					}
				}
				return 0
			},
		},
		{
			name: "meminfo", checks: []string{"Memory"}, results: []string{"Memory"},
			golden: "MemTotal:       16384000 kB\nMemFree:           90000 kB\nMemAvailable:      80000 kB",
			set:    func(c *seamContent, s string) { c.meminfoLines = []string{s} },
			records: func(r []runner.Result) int {
				if meminfoProducedData(r) {
					return 1
				}
				return 0
			},
		},
		{
			name: "loadavg", checks: []string{"CPU Load"}, results: []string{"CPU Load"},
			golden: "9999.00 9999.00 9999.00 1/234 5678",
			set:    func(c *seamContent, s string) { c.loadavg = s },
			records: func(r []runner.Result) int {
				if loadavgProducedData(r) {
					return 1
				}
				return 0
			},
		},
		{
			name: "smartctl-attributes", checks: []string{"Disk"}, results: []string{"Disk"},
			golden: smartBaselineAttr1 + "\n" + smartBaselineAttr2,
			set:    func(c *seamContent, s string) { c.smartAttrLine1, c.smartAttrLine2 = s, "" },
			records: func(r []runner.Result) int {
				if smartProducedData(r) {
					return 1
				}
				return 0
			},
		},
		{
			// The health line is one verdict word; there is no separate "record"
			// to count, so oracle 2 cannot be decided for it (reported, not run).
			name: "smartctl-health", checks: []string{"Disk"}, results: []string{"Disk"},
			golden:  "SMART overall-health self-assessment test result: FAILED!",
			set:     func(c *seamContent, s string) { c.smartHealth = s },
			records: func([]runner.Result) int { return -1 },
		},
	}
}

// ── verdict model ────────────────────────────────────────────────────────────────

// pfvVerdict is the per-seam reading of one replay run.
type pfvVerdict struct {
	records int
	sev     int // 0 ok, 1 warn, 2 crit — max over the seam's insights (Unverified ones excluded)
	unk     int // visible "could not check" signals: Err, NotRecorded, Unverified insights
}

func pfvSev(level string) int {
	switch strings.ToUpper(level) {
	case "CRIT", "CRITICAL":
		return 2
	case "WARN", "WARNING":
		return 1
	}
	return 0
}

func pfvRun(s pfvSeam, text string) pfvVerdict {
	if s.run != nil {
		return s.run(text)
	}
	c := seamDefaults()
	s.set(&c, text)
	results, insights, _ := replayBundle(buildBundleFrom(c), false, true, false, false)
	v := pfvVerdict{records: s.records(results)}
	for _, n := range s.results {
		if r := findResult(results, n); r != nil && (r.Err != nil || r.NotRecorded) {
			v.unk++
		}
	}
	for _, in := range insights {
		for _, ck := range s.checks {
			if in.Check != ck {
				continue
			}
			if in.Unverified && !failedInputGapNote(in) {
				v.unk++
			} else if sv := pfvSev(in.Level); sv > v.sev {
				v.sev = sv
			}
		}
	}
	return v
}

// failedInputGapNote is the note ApplyThresholds adds for an input the bundle
// never recorded. The seam bundles are minimal, so such a note says the bundle
// is incomplete, not that the parser made the noise visible: it is not counted.
func failedInputGapNote(in models.Insight) bool {
	return in.UnverifiedReason == models.ReasonNotRecorded && strings.Contains(in.Message, " not verified — could not read ")
}

// visibleVs: the run is visibly unparsed when it carries more "could not
// check" signals than the reference run does.
func (v pfvVerdict) visibleVs(ref pfvVerdict) bool { return v.unk > ref.unk }

// ── oracle 2: no silent zero ─────────────────────────────────────────────────────

var pfvShapes = map[string]string{
	"random-words":  "lorem ipsum dolor sit amet consectetur adipiscing",
	"other-version": "Tool v9.99.1 (build 2031) -- usage: tool [OPTIONS]\n  --help  show this text\n",
	"html-error":    "<html><head><title>503</title></head><body><h1>Service Unavailable</h1></body></html>",
	"binary-noise":  "\x01\x02\x7f\xfe\xfd\xaa\x55\x00\x10\x13\x80\x81\xc3\x28",
	"localized":     "Gesamtspeicher: sechzehn Gigabyte\nFrei: viel",
	"json-object":   `{"error":"not supported","code":501}`,
}

// pfvNoSilentZero returns one violation string per (shape) whose output is
// non-empty, yielded zero records, and is neither visibly unknown nor worse
// than healthy.
func pfvNoSilentZero(s pfvSeam, shapes map[string]string) []string {
	if s.records != nil && s.records(nil) == -1 {
		return nil
	}
	ref := pfvRun(s, s.golden)
	var out []string
	for _, k := range pfvKeys(shapes) {
		v := pfvRun(s, shapes[k])
		if v.records == 0 && v.sev == 0 && !v.visibleVs(ref) {
			out = append(out, k)
		}
	}
	return out
}

// ── oracle 3: prefix monotonicity ────────────────────────────────────────────────

const pfvMaxCuts = 300

// pfvCuts returns every byte cut of s (capped at pfvMaxCuts, evenly spaced when
// s is longer) plus every line cut. Exhaustive below the cap.
func pfvCuts(s string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p != "" && p != s && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	step := 1
	if len(s) > pfvMaxCuts {
		step = (len(s) + pfvMaxCuts - 1) / pfvMaxCuts
	}
	for i := 0; i < len(s); i += step {
		add(s[:i])
	}
	for i, ch := range s {
		if ch == '\n' {
			add(s[:i])
			add(s[:i+1])
		}
	}
	return out
}

// pfvPrefixViolations returns the prefixes whose verdict is better than the
// full output's without being visibly unknown.
func pfvPrefixViolations(s pfvSeam, full string, cuts []string) []string {
	ref := pfvRun(s, full)
	var out []string
	for _, p := range cuts {
		v := pfvRun(s, p)
		if v.sev < ref.sev && !v.visibleVs(ref) {
			out = append(out, fmt.Sprintf("%q", p))
		}
	}
	return out
}

// ── oracle 4: format variants ────────────────────────────────────────────────────

type pfvTransform struct {
	name string
	fn   func(string) string
}

func pfvTransforms() []pfvTransform {
	return []pfvTransform{
		{"crlf", func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }},
		{"tabs-for-spaces", func(s string) string { return strings.ReplaceAll(s, " ", "\t") }},
		{"trailing-blank-lines", func(s string) string { return s + "\n\n\n" }},
		{"leading-blank-line", func(s string) string { return "\n" + s }},
		{"kb-to-KiB", func(s string) string { return strings.ReplaceAll(s, " kB", " KiB") }},
		{"decimal-comma", func(s string) string {
			// 0.30 -> 0,30 only between digits
			b := []byte(s)
			for i := 1; i+1 < len(b); i++ {
				if b[i] == '.' && b[i-1] >= '0' && b[i-1] <= '9' && b[i+1] >= '0' && b[i+1] <= '9' {
					b[i] = ','
				}
			}
			return string(b)
		}},
		{"thousands-separator", func(s string) string {
			// 1234 (>=4 digits, standalone) -> 1,234 ; kept simple: group the first long digit run
			b := []byte(s)
			start := -1
			for i := 0; i <= len(b); i++ {
				d := i < len(b) && b[i] >= '0' && b[i] <= '9'
				if d && start < 0 {
					start = i
				}
				if !d && start >= 0 {
					if i-start >= 4 && (start == 0 || b[start-1] != '.') && (i == len(b) || b[i] != '.') {
						run := string(b[start:i])
						var g []string
						for len(run) > 3 {
							g = append([]string{run[len(run)-3:]}, g...)
							run = run[:len(run)-3]
						}
						g = append([]string{run}, g...)
						return string(b[:start]) + strings.Join(g, ",") + string(b[i:])
					}
					start = -1
				}
			}
			return s
		}},
		{"localized-header-words", func(s string) string {
			r := strings.NewReplacer("SMART overall-health self-assessment test result", "SMART Gesamtbewertung des Gesundheitstests", "MemTotal", "Gesamt", "MemAvailable", "Verfuegbar")
			return r.Replace(s)
		}},
	}
}

// pfvVariantViolations: transforms that change the seam verdict without the run
// being visibly unparsed. A transform that does not change the text is skipped.
func pfvVariantViolations(s pfvSeam, text string, ts []pfvTransform) []string {
	ref := pfvRun(s, text)
	var out []string
	for _, t := range ts {
		alt := t.fn(text)
		if alt == text {
			continue
		}
		v := pfvRun(s, alt)
		if v.visibleVs(ref) {
			continue
		}
		if v.sev != ref.sev || (v.records > 0) != (ref.records > 0) {
			out = append(out, t.name)
		}
	}
	return out
}

func pfvKeys(m map[string]string) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}
