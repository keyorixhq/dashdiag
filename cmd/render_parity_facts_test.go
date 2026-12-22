package cmd

// Render parity (DDRENDER-1): fact extractors. Each extractor parses one
// rendered format back into the canonical fact set; it never calls the
// renderer's own helpers (it re-reads the text). See docs/fuzzing/render-parity.md.

import (
	"encoding/json"
	"fmt"
	"html"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// pfacts is the canonical fact set. A kind a format does not carry stays unset
// (has* false / nil map) and is not compared.
type pfacts struct {
	hasVerdict bool
	verdict    string // OK | WARN | CRIT

	hasCrit, hasWarn, hasInfo bool
	crit, warn, info          int

	insights map[string]int    // "LEVEL|check" multiset; nil = not carried
	checks   map[string]string // check name -> status; nil = not carried

	hasHost bool
	host    string

	omitted int // findings the format says it left out (share text)
}

func parityKey(level, check string) string { return level + "|" + check }

// ---- JSON -----------------------------------------------------------------

func extractJSONFacts(data []byte) (pfacts, error) {
	var doc struct {
		Hostname string                          `json:"hostname"`
		Verdict  string                          `json:"verdict"`
		Counts   struct{ Crit, Warn, Info int }  `json:"counts"`
		Checks   []struct{ Name, Status string } `json:"checks"`
		Insights []struct{ Check, Level string } `json:"insights"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return pfacts{}, err
	}
	f := pfacts{
		hasVerdict: true, verdict: doc.Verdict,
		hasCrit: true, crit: doc.Counts.Crit,
		hasWarn: true, warn: doc.Counts.Warn,
		hasInfo: true, info: doc.Counts.Info,
		hasHost: true, host: doc.Hostname,
		insights: map[string]int{}, checks: map[string]string{},
	}
	for _, i := range doc.Insights {
		f.insights[parityKey(i.Level, i.Check)]++
	}
	for _, c := range doc.Checks {
		f.checks[c.Name] = c.Status
	}
	return f, nil
}

// ---- decode text (RenderReportText) ----------------------------------------

var (
	reTextVerdict = regexp.MustCompile(`(?m)^VERDICT: (\S+)   \((\d+) CRIT, (\d+) WARN, (\d+) INFO across \d+ checks\)$`)
	reTextInsight = regexp.MustCompile(`(?m)^\[(CRIT|WARN|INFO)\] (.*?): `)
)

// extractDecodeTextFacts: the check name may itself contain ": ", so the name is
// taken as the longest prefix the model names allow; known lists the model's
// names for the level (the parse is "which known name starts this line").
func extractDecodeTextFacts(s, osLabel string, known map[string]bool) (pfacts, error) {
	m := reTextVerdict.FindStringSubmatch(s)
	if m == nil {
		return pfacts{}, fmt.Errorf("no VERDICT line")
	}
	f := pfacts{hasVerdict: true, verdict: m[1], hasCrit: true, hasWarn: true, hasInfo: true, insights: map[string]int{}}
	f.crit, _ = strconv.Atoi(m[2])
	f.warn, _ = strconv.Atoi(m[3])
	f.info, _ = strconv.Atoi(m[4])
	first := strings.SplitN(s, "\n", 2)[0]
	pre, suf := "DashDiag report — ", " · "+osLabel
	if strings.HasPrefix(first, pre) && strings.HasSuffix(first, suf) {
		f.hasHost, f.host = true, strings.TrimSuffix(strings.TrimPrefix(first, pre), suf)
	}
	for _, line := range strings.Split(s, "\n") {
		lm := reTextInsight.FindStringSubmatch(line)
		if lm == nil {
			continue
		}
		rest := strings.TrimPrefix(line, "["+lm[1]+"] ")
		name := ""
		for k := range known { // longest known name that is followed by ": "
			if strings.HasPrefix(rest, k+": ") && len(k) > len(name) {
				name = k
			}
		}
		if name == "" {
			name = lm[2]
		}
		f.insights[parityKey(lm[1], name)]++
	}
	return f, nil
}

// ---- markdown report ---------------------------------------------------------

var (
	reMDHost    = regexp.MustCompile("(?m)^\\*\\*Host:\\*\\* `(.*)`  $")
	reMDCrit    = regexp.MustCompile(`\*\*(\d+) critical\*\* issue`)
	reMDWarn    = regexp.MustCompile(`\*\*(\d+) warning\(s\)\*\*`)
	reMDIssue   = regexp.MustCompile(`(?m)^### \S+ (CRIT|WARN|INFO) — \[(.*)\]\(\S*\)$`)
	reMDRow     = regexp.MustCompile(`(?m)^\| \[(.*)\]\(\S*\) \| \S+ (CRIT|WARN|INFO|OK) \|$`)
	reMDSummary = regexp.MustCompile(`(?s)## Summary\n\n(.*?)\n## `)
)

func extractMarkdownFacts(s string) (pfacts, error) {
	sm := reMDSummary.FindStringSubmatch(s)
	if sm == nil {
		return pfacts{}, fmt.Errorf("no Summary section")
	}
	sum := sm[1]
	f := pfacts{hasVerdict: true, hasCrit: true, hasWarn: true, insights: map[string]int{}, checks: map[string]string{}}
	if m := reMDCrit.FindStringSubmatch(sum); m != nil {
		f.crit, _ = strconv.Atoi(m[1])
	}
	if m := reMDWarn.FindStringSubmatch(sum); m != nil {
		f.warn, _ = strconv.Atoi(m[1])
	}
	switch {
	case f.crit > 0:
		f.verdict = "CRIT"
	case f.warn > 0, strings.Contains(sum, "Not fully verified"):
		f.verdict = "WARN"
	case strings.Contains(sum, "All checks passed"), strings.Contains(sum, "No findings"):
		f.verdict = "OK"
	default:
		f.verdict = "?"
	}
	if m := reMDHost.FindStringSubmatch(s); m != nil {
		f.hasHost, f.host = true, m[1]
	}
	for _, m := range reMDIssue.FindAllStringSubmatch(s, -1) {
		f.insights[parityKey(m[1], m[2])]++
	}
	for _, m := range reMDRow.FindAllStringSubmatch(s, -1) {
		f.checks[m[1]] = m[2]
	}
	return f, nil
}

// ---- HTML report (tolerant tag walk) -----------------------------------------

var (
	reHTMLHost  = regexp.MustCompile(`<b>Host:</b> <code>(.*?)</code>`)
	reHTMLBadge = regexp.MustCompile(`<span class="badge">(.*?)</span>`)
	reHTMLChip  = regexp.MustCompile(`<span class="chip (crit|warn|info)">(\d+) `)
	reHTMLIssue = regexp.MustCompile(`<span class="tag">(CRIT|WARN|INFO)</span>\s*<span class="check"><a href="[^"]*">(.*?)</a></span>`)
	reHTMLRow   = regexp.MustCompile(`(?s)<td><a href="[^"]*">(.*?)</a></td>\s*<td><span class="st \w+">(CRIT|WARN|INFO|OK)</span></td>`)
)

func extractHTMLFacts(s string) (pfacts, error) {
	b := reHTMLBadge.FindStringSubmatch(s)
	if b == nil {
		return pfacts{}, fmt.Errorf("no verdict badge")
	}
	f := pfacts{hasVerdict: true, hasCrit: true, hasWarn: true, hasInfo: true, insights: map[string]int{}, checks: map[string]string{}}
	switch html.UnescapeString(b[1]) {
	case "CRITICAL":
		f.verdict = "CRIT"
	case "WARNING", "NOT VERIFIED":
		f.verdict = "WARN"
	case "HEALTHY", "NO FINDINGS":
		f.verdict = "OK"
	default:
		f.verdict = "?"
	}
	for _, m := range reHTMLChip.FindAllStringSubmatch(s, -1) {
		n, _ := strconv.Atoi(m[2])
		switch m[1] {
		case "crit":
			f.crit = n
		case "warn":
			f.warn = n
		case "info":
			f.info = n
		}
	}
	if m := reHTMLHost.FindStringSubmatch(s); m != nil {
		f.hasHost, f.host = true, html.UnescapeString(m[1])
	}
	for _, m := range reHTMLIssue.FindAllStringSubmatch(s, -1) {
		f.insights[parityKey(m[1], html.UnescapeString(m[2]))]++
	}
	for _, m := range reHTMLRow.FindAllStringSubmatch(s, -1) {
		f.checks[html.UnescapeString(m[1])] = m[2]
	}
	return f, nil
}

// ---- share text -----------------------------------------------------------------

var (
	reShareVerdict = regexp.MustCompile(`(?m)^Verdict: (OK|WARN|CRIT)`)
	reShareCounts  = regexp.MustCompile(`(?m)^Verdict: CRIT — (\d+) critical, (\d+) warning`)
	reShareWarnN   = regexp.MustCompile(`(?m)^Verdict: WARN — (\d+) warning`)
	reShareFinding = regexp.MustCompile(`(?m)^\[(CRIT|WARN|INFO)\] (\S*) — `)
	reShareOmitted = regexp.MustCompile(`(?m)^… (\d+) more finding\(s\) omitted`)
)

// extractShareFacts: share text carries the check as its catalog slug.
func extractShareFacts(s, osLabel string) (pfacts, error) {
	v := reShareVerdict.FindStringSubmatch(s)
	if v == nil {
		return pfacts{}, fmt.Errorf("no Verdict line")
	}
	f := pfacts{hasVerdict: true, verdict: v[1], hasCrit: true, hasWarn: true, insights: map[string]int{}}
	if m := reShareCounts.FindStringSubmatch(s); m != nil {
		f.crit, _ = strconv.Atoi(m[1])
		f.warn, _ = strconv.Atoi(m[2])
	} else if m := reShareWarnN.FindStringSubmatch(s); m != nil {
		f.warn, _ = strconv.Atoi(m[1])
	}
	first := strings.SplitN(s, "\n", 2)[0]
	if osLabel != "" && strings.Contains(first, " · "+osLabel+" · dsd ") {
		f.hasHost, f.host = true, first[:strings.Index(first, " · "+osLabel+" · dsd ")]
	}
	for _, m := range reShareFinding.FindAllStringSubmatch(s, -1) {
		f.insights[parityKey(m[1], m[2])]++
	}
	if m := reShareOmitted.FindStringSubmatch(s); m != nil {
		f.omitted, _ = strconv.Atoi(m[1])
	}
	return f, nil
}

// ---- Prometheus -------------------------------------------------------------------

var (
	rePromHealth = regexp.MustCompile(`(?m)^dsd_health_status (\d+)$`)
	rePromCheck  = regexp.MustCompile(`(?m)^dsd_check_status\{check="([^"]*)"\} (\d+)$`)
)

// extractPromFacts: verdict is the 0/1/2 gauge; check status is the gauge as a
// string, keyed by the label (and "#dup" counts series seen more than once).
func extractPromFacts(s string) (pfacts, map[string]int, error) {
	m := rePromHealth.FindStringSubmatch(s)
	if m == nil {
		return pfacts{}, nil, fmt.Errorf("no dsd_health_status")
	}
	f := pfacts{hasVerdict: true, verdict: []string{"OK", "WARN", "CRIT"}[min(parityAtoi(m[1]), 2)], checks: map[string]string{}}
	seen := map[string]int{}
	for _, c := range rePromCheck.FindAllStringSubmatch(s, -1) {
		f.checks[c[1]] = c[2]
		seen[c[1]]++
	}
	return f, seen, nil
}

func parityAtoi(s string) int { n, _ := strconv.Atoi(s); return n }

// ---- Nagios -------------------------------------------------------------------------

var reNagios = regexp.MustCompile(`^DASHDIAG (OK|WARNING|CRITICAL) - (.*)$`)

type nagiosFacts struct {
	verdict    string
	crit, warn int // distinct checks named at that level, -1 when not stated
	failed     int // "N check(s) failed to run", -1 when not stated
	text       string
}

func extractNagiosFacts(line string) (nagiosFacts, error) {
	first := strings.SplitN(line, "\n", 2)[0]
	first = strings.SplitN(first, " | ", 2)[0]
	m := reNagios.FindStringSubmatch(first)
	if m == nil {
		return nagiosFacts{}, fmt.Errorf("not a plugin line: %q", first)
	}
	n := nagiosFacts{crit: -1, warn: -1, failed: -1, text: m[2]}
	n.verdict = map[string]string{"OK": "OK", "WARNING": "WARN", "CRITICAL": "CRIT"}[m[1]]
	grab := func(re string) int {
		if g := regexp.MustCompile(re).FindStringSubmatch(m[2]); g != nil {
			return parityAtoi(g[1])
		}
		return -1
	}
	n.crit = grab(`^(\d+) critical`)
	n.warn = grab(`(?:^|, )(\d+) warning`)
	n.failed = grab(`(?:^|, )(\d+) check\(s\) failed to run`)
	return n, nil
}

func paritySortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
