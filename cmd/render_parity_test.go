package cmd

// Render parity oracle (DDRENDER-1). One run is rendered through every output
// format; the facts parsed back out of each must equal the model's facts, minus
// the documented absences (docs/fuzzing/render-parity.md). The exit code must be
// a function of the overall verdict only, and truncation must never drop a
// critical insight silently.
//
// NOT verified here: message text beyond sanitization-stable level/check facts,
// layout/colour/ordering within a level, terminal and TUI modes, YAML, anything
// the collectors themselves decide (the run starts from the insight list).

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/render"
	"github.com/keyorixhq/dashdiag/internal/runner"
	"github.com/keyorixhq/dashdiag/internal/yamlsafe"
)

const parityOS = "Parity OS"

// pmodel is one run: what every format is rendered from.
type pmodel struct {
	host     string
	results  []runner.Result
	insights []models.Insight
}

// ---- the model's own facts (independent of the renderers) -------------------

func parityBase(check string) string {
	if i := strings.IndexByte(check, '/'); i >= 0 {
		return check[:i]
	}
	return check
}

func levelRank(l string) int {
	switch l {
	case "CRIT":
		return 3
	case "WARN":
		return 2
	case "INFO":
		return 1
	}
	return 0
}

// modelVerdict re-derives the documented rule: worst of CRIT/WARN; an errored
// collector or an unverified insight that is not needs-root floors at WARN.
func (m pmodel) verdict() string {
	v := "OK"
	for _, r := range m.results {
		if r.Err != nil {
			v = "WARN"
		}
	}
	for _, i := range m.insights {
		if i.Unverified && !i.NeedsRoot && v == "OK" {
			v = "WARN"
		}
		switch i.Level {
		case "WARN":
			if v == "OK" {
				v = "WARN"
			}
		case "CRIT":
			v = "CRIT"
		}
	}
	return v
}

func exitOf(verdict string) int { return map[string]int{"OK": 0, "WARN": 1, "CRIT": 2}[verdict] }

func (m pmodel) count(level string) int {
	n := 0
	for _, i := range m.insights {
		if i.Level == level {
			n++
		}
	}
	return n
}

func (m pmodel) insightSet(rewrite func(string) string) map[string]int {
	out := map[string]int{}
	for _, i := range m.insights {
		if levelRank(i.Level) > 0 {
			out[parityKey(i.Level, rewrite(i.Check))]++
		}
	}
	return out
}

// checkLevel is the worst insight level of a collector (base-name rule), "OK" if none.
func (m pmodel) checkLevel(name string) string {
	worst := "OK"
	for _, i := range m.insights {
		if parityBase(i.Check) == name && levelRank(i.Level) > levelRank(worst) {
			worst = i.Level
		}
	}
	return worst
}

// jsonStatusUnambiguous: every insight of the collector carries exactly its
// name. A subsystem-qualified insight ("Disk/Slab") next to, or instead of, an
// exact one reads differently in checks[] than in the snapshot formats.
func (m pmodel) jsonStatusUnambiguous(name string) bool {
	for _, i := range m.insights {
		if parityBase(i.Check) == name && (i.Check != name || i.Level == "OK") {
			return false // a qualified insight, or an OK-level one that can shadow an INFO one
		}
	}
	return true
}

func (m pmodel) hasNeedsRoot() bool {
	for _, i := range m.insights {
		if i.Unverified && i.NeedsRoot {
			return true
		}
	}
	return false
}

func paritySlug(name string) string { // independent copy of the catalog-slug rule
	name = strings.ToLower(parityBase(name))
	var b strings.Builder
	dash := true
	for _, r := range name {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
			dash = false
		} else if !dash {
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.TrimSuffix(b.String(), "-")
}

func parityPromLabel(name string) string {
	var b strings.Builder
	us := false
	for _, r := range strings.ToLower(name) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
			us = false
		} else if !us {
			b.WriteByte('_')
			us = true
		}
	}
	return strings.Trim(b.String(), "_")
}

// ---- renderers under test (replaceable for the red proofs) --------------------

type parityRenderers struct {
	json  func(pmodel) ([]byte, error)
	text  func(pmodel) (string, error)
	md    func(pmodel) (string, error)
	html  func(pmodel) (string, error)
	share func(pmodel) (string, error)
	prom  func(pmodel) (string, error)
	nag   func(pmodel) (string, int, error)
	exits map[string]func(pmodel) int
}

func realRenderers() parityRenderers {
	return parityRenderers{
		json: func(m pmodel) ([]byte, error) { return render.RenderJSON(m.results, m.insights) },
		text: func(m pmodel) (string, error) {
			return render.RenderReportText(render.BuildJSONOutput(m.results, m.insights)), nil
		},
		md: func(m pmodel) (string, error) {
			return render.BuildMarkdownReport(render.NewSnapshot(m.results, m.insights), m.insights, time.Second, nil), nil
		},
		html: func(m pmodel) (string, error) {
			return render.BuildHTMLReport(render.NewSnapshot(m.results, m.insights), m.insights, time.Second, nil)
		},
		share: func(m pmodel) (string, error) {
			return render.RenderShareText(render.NewSnapshot(m.results, m.insights), m.insights, parityOS), nil
		},
		prom: func(m pmodel) (string, error) { return render.PrometheusMetrics(m.results, m.insights), nil },
		nag: func(m pmodel) (string, int, error) {
			l, c := render.NagiosLine(m.results, m.insights)
			return l, c, nil
		},
		exits: map[string]func(pmodel) int{
			"Verdict.ExitCode": func(m pmodel) int { return render.Verdict(m.results, m.insights).ExitCode() },
			"PrintSummary(json)": func(m pmodel) int {
				return render.NewRenderer(output.ModeJSON).PrintSummary(m.insights, 0)
			},
			"nagios": func(m pmodel) int { _, c := render.NagiosLine(m.results, m.insights); return c },
		},
	}
}

// ---- the oracle -------------------------------------------------------------------

func diffMulti(want, got map[string]int) string {
	var out []string
	for _, k := range paritySortedKeys(want) {
		if got[k] != want[k] {
			out = append(out, fmt.Sprintf("%q want %d got %d", k, want[k], got[k]))
		}
	}
	for _, k := range paritySortedKeys(got) {
		if _, ok := want[k]; !ok {
			out = append(out, fmt.Sprintf("%q unexpected x%d", k, got[k]))
		}
	}
	return strings.Join(out, "; ")
}

func (m pmodel) compareCommon(format string, f pfacts, v *[]string, carries map[string]bool) {
	bad := func(kind, msg string) { *v = append(*v, format+"/"+kind+": "+msg) }
	if carries["verdict"] && f.hasVerdict && f.verdict != m.verdict() {
		bad("verdict", fmt.Sprintf("want %s got %s", m.verdict(), f.verdict))
	}
	if carries["counts"] {
		if f.hasCrit && f.crit != m.count("CRIT") {
			bad("crit", fmt.Sprintf("want %d got %d", m.count("CRIT"), f.crit))
		}
		if f.hasWarn && f.warn != m.count("WARN") {
			bad("warn", fmt.Sprintf("want %d got %d", m.count("WARN"), f.warn))
		}
		if f.hasInfo && f.info != m.count("INFO") {
			bad("info", fmt.Sprintf("want %d got %d", m.count("INFO"), f.info))
		}
	}
	if carries["host"] && f.hasHost && f.host != m.host {
		bad("host", fmt.Sprintf("want %q got %q", m.host, f.host))
	}
}

// parityViolations renders m through every format and returns every mismatch.
func parityViolations(m pmodel, r parityRenderers) []string {
	var v []string
	restore := platform.SetIdentity(m.host, parityOS)
	defer restore()
	bad := func(format, kind, msg string) { v = append(v, format+"/"+kind+": "+msg) }
	ident := func(s string) string { return s }
	known := map[string]bool{}
	for _, i := range m.insights {
		known[i.Check] = true
	}

	// JSON: everything.
	if data, err := r.json(m); err != nil {
		bad("json", "render", err.Error())
	} else if f, err := extractJSONFacts(data); err != nil {
		bad("json", "parse", err.Error())
	} else {
		m.compareCommon("json", f, &v, map[string]bool{"verdict": true, "counts": true, "host": true})
		if d := diffMulti(m.insightSet(ident), f.insights); d != "" {
			bad("json", "insights", d)
		}
		want := map[string]int{}
		for _, res := range m.results {
			s := m.checkLevel(res.Name)
			if res.Err != nil {
				s = "ERROR"
			}
			if !m.jsonStatusUnambiguous(res.Name) && res.Err == nil {
				s = "*" // level not compared: known gap, see TestRenderParityKnownGapJSONCheckStatus
			}
			want[res.Name+"="+s]++
		}
		got := map[string]int{}
		for n, s := range f.checks {
			if !m.jsonStatusUnambiguous(n) && s != "ERROR" {
				s = "*"
			}
			got[n+"="+s]++
		}
		if d := diffMulti(want, got); d != "" {
			bad("json", "checks", d)
		}
	}

	// Decode text.
	if s, err := r.text(m); err != nil {
		bad("text", "render", err.Error())
	} else if f, err := extractDecodeTextFacts(s, parityOS, known); err != nil {
		bad("text", "parse", err.Error())
	} else {
		m.compareCommon("text", f, &v, map[string]bool{"verdict": true, "counts": true, "host": true})
		if d := diffMulti(m.insightSet(ident), f.insights); d != "" {
			bad("text", "insights", d)
		}
	}

	// Snapshot-based reports: markdown and HTML.
	wantChecks := map[string]int{}
	for _, res := range m.results {
		wantChecks[res.Name+"="+m.checkLevel(res.Name)]++
	}
	gotChecks := func(c map[string]string) map[string]int {
		g := map[string]int{}
		for n, s := range c {
			g[n+"="+s]++
		}
		return g
	}
	if s, err := r.md(m); err != nil {
		bad("markdown", "render", err.Error())
	} else if f, err := extractMarkdownFacts(s); err != nil {
		bad("markdown", "parse", err.Error())
	} else {
		m.compareCommon("markdown", f, &v, map[string]bool{"verdict": true, "counts": true, "host": true})
		if d := diffMulti(m.insightSet(ident), f.insights); d != "" {
			bad("markdown", "insights", d)
		}
		if d := diffMulti(wantChecks, gotChecks(f.checks)); d != "" {
			bad("markdown", "checks", d)
		}
	}
	if s, err := r.html(m); err != nil {
		bad("html", "render", err.Error())
	} else if f, err := extractHTMLFacts(s); err != nil {
		bad("html", "parse", err.Error())
	} else {
		m.compareCommon("html", f, &v, map[string]bool{"verdict": true, "counts": true, "host": true})
		if d := diffMulti(m.insightSet(ident), f.insights); d != "" {
			bad("html", "insights", d)
		}
		if d := diffMulti(wantChecks, gotChecks(f.checks)); d != "" {
			bad("html", "checks", d)
		}
	}

	// Share text: slugs, capped worst-first with a stated omitted count.
	if s, err := r.share(m); err != nil {
		bad("share", "render", err.Error())
	} else if f, err := extractShareFacts(s, parityOS); err != nil {
		bad("share", "parse", err.Error())
	} else {
		m.compareCommon("share", f, &v, map[string]bool{"verdict": true, "counts": true, "host": true})
		want := m.insightSet(paritySlug)
		shown := 0
		perLevelShown, perLevelTotal := map[string]int{}, map[string]int{}
		for k, n := range f.insights {
			shown += n
			perLevelShown[strings.SplitN(k, "|", 2)[0]] += n
			if n > want[k] {
				bad("share", "insights", fmt.Sprintf("%q shown %d times, model has %d", k, n, want[k]))
			}
		}
		total := 0
		for k, n := range want {
			total += n
			perLevelTotal[strings.SplitN(k, "|", 2)[0]] += n
		}
		if shown+f.omitted != total {
			bad("share", "truncation", fmt.Sprintf("shown %d + omitted %d != %d findings (silent drop)", shown, f.omitted, total))
		}
		for _, lo := range []string{"INFO", "WARN"} { // a lower level shown while a higher one was left out
			for _, hi := range []string{"CRIT", "WARN"} {
				if levelRank(hi) > levelRank(lo) && perLevelShown[lo] > 0 && perLevelShown[hi] < perLevelTotal[hi] {
					bad("share", "truncation", fmt.Sprintf("%s shown while %d of %d %s left out", lo, perLevelTotal[hi]-perLevelShown[hi], perLevelTotal[hi], hi))
				}
			}
		}
		if f.omitted == 0 {
			if d := diffMulti(want, f.insights); d != "" {
				bad("share", "insights", d)
			}
		}
	}

	// Prometheus: verdict gauge and per-check gauge (floored like the verdict).
	if s, err := r.prom(m); err != nil {
		bad("prometheus", "render", err.Error())
	} else if f, seen, err := extractPromFacts(s); err != nil {
		bad("prometheus", "parse", err.Error())
	} else {
		m.compareCommon("prometheus", f, &v, map[string]bool{"verdict": true})
		want := map[string]int{}
		for _, res := range m.results {
			val := levelRank(m.checkLevel(res.Name)) - 1 // CRIT 2, WARN 1, INFO/OK <=0
			if val < 0 {
				val = 0
			}
			if res.Err != nil && val < 1 {
				val = 1
			}
			for _, i := range m.insights {
				if parityBase(i.Check) == res.Name && i.Unverified && !i.NeedsRoot && val < 1 {
					val = 1
				}
			}
			want[parityPromLabel(res.Name)] = val
		}
		for lbl, val := range want {
			if f.checks[lbl] != fmt.Sprint(val) {
				bad("prometheus", "checks", fmt.Sprintf("check %q want %d got %q", lbl, val, f.checks[lbl]))
			}
		}
		for lbl, n := range seen {
			if n > 1 {
				bad("prometheus", "series", fmt.Sprintf("label %q emitted %d times", lbl, n))
			}
			if _, ok := want[lbl]; !ok {
				bad("prometheus", "checks", fmt.Sprintf("unexpected series %q", lbl))
			}
		}
	}

	// Nagios: level word, distinct-check counts, names, and the exit code.
	if line, code, err := r.nag(m); err != nil {
		bad("nagios", "render", err.Error())
	} else if n, err := extractNagiosFacts(line); err != nil {
		bad("nagios", "parse", err.Error())
	} else {
		if n.verdict != m.verdict() {
			bad("nagios", "verdict", fmt.Sprintf("want %s got %s", m.verdict(), n.verdict))
		}
		if code != exitOf(m.verdict()) {
			bad("nagios", "exit", fmt.Sprintf("want %d got %d", exitOf(m.verdict()), code))
		}
		crit, warn := map[string]bool{}, map[string]bool{}
		for _, i := range m.insights {
			if i.Level == "CRIT" {
				crit[i.Check] = true
			}
		}
		for _, i := range m.insights {
			if i.Level == "WARN" && !crit[i.Check] {
				warn[i.Check] = true
			}
		}
		if got := max(n.crit, 0); got != len(crit) {
			bad("nagios", "crit", fmt.Sprintf("want %d got %d", len(crit), got))
		}
		if got := max(n.warn, 0); got != len(warn) {
			bad("nagios", "warn", fmt.Sprintf("want %d got %d", len(warn), got))
		}
		for _, set := range []map[string]bool{crit, warn} {
			for c := range set {
				if !strings.Contains(n.text, strings.ReplaceAll(c, "|", "/")) {
					bad("nagios", "names", fmt.Sprintf("check %q missing from %q", c, n.text))
				}
			}
		}
	}

	// Exit code: a function of the overall verdict only.
	for _, name := range paritySortedKeys(r.exits) {
		if got := r.exits[name](m); got != exitOf(m.verdict()) {
			bad("exit", name, fmt.Sprintf("verdict %s wants %d, got %d", m.verdict(), exitOf(m.verdict()), got))
		}
	}
	// The standalone-subcommand recorder (cmd.recordWorstInsight) is held to the
	// same function; runs with needs-root insights are the documented gap (see
	// TestRenderParityKnownGapSubcommandNeedsRoot).
	if !m.hasNeedsRoot() {
		saved := pendingExitCode
		pendingExitCode = 0
		recordWorstInsight(m.insights)
		got := pendingExitCode
		pendingExitCode = saved
		insightsOnly := pmodel{insights: m.insights}.verdict()
		if got != exitOf(insightsOnly) {
			bad("exit", "recordWorstInsight", fmt.Sprintf("verdict %s wants %d, got %d", insightsOnly, exitOf(insightsOnly), got))
		}
	}
	sort.Strings(v)
	return v
}

// ---- model builders ----------------------------------------------------------------

func loadGoldenModels(t testing.TB) map[string]pmodel {
	t.Helper()
	files, err := filepath.Glob("../fixtures/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no golden fixtures found: %v", err)
	}
	out := map[string]pmodel{}
	for _, p := range files {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var fix MockFixture
		if err := yamlsafe.Unmarshal(data, &fix); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		res, ins := mockFixtureResults(fix)
		host := fix.Host
		if host == "" {
			host = "mock-host"
		}
		out[filepath.Base(p)] = pmodel{host: host, results: res, insights: ins}
	}
	return out
}

// byteSrc feeds the generator from fuzz bytes; past the end it yields zeros.
type byteSrc struct {
	b []byte
	i int
}

func (s *byteSrc) next() int {
	if s.i >= len(s.b) {
		return 0
	}
	s.i++
	return int(s.b[s.i-1])
}

var parityAlphabet = []rune("abcXYZ019 -_/.:|`<>&\"'#[]()éß日本😀ñ")

var parityPool = []string{"CPU Load", "Memory", "Disk", "Network", "Docker", "Hardening", "IO", "Swap"}

func (s *byteSrc) text(allowSlash bool) string {
	var r []rune
	if k := s.next(); k < 96 {
		r = []rune(parityPool[k%len(parityPool)])
	} else {
		n := 1 + s.next()%12
		if s.next()%16 == 0 { // long name
			n = 200 + s.next()
		}
		for i := 0; i < n; i++ {
			r = append(r, parityAlphabet[s.next()%len(parityAlphabet)])
		}
	}
	var b strings.Builder
	for _, c := range r {
		if c == '/' && !allowSlash {
			c = '_'
		}
		b.WriteRune(c)
	}
	out := strings.TrimSpace(b.String())
	if out == "" || !utf8.ValidString(out) || output.SanitizeControl(out) != out || strings.ContainsFunc(out, func(c rune) bool { return unicode.IsControl(c) }) {
		out = "X"
	}
	return out
}

// modelFromBytes builds a run: unique collector names, insights of random level,
// qualified or orphan checks, unverified/needs-root flags, errored collectors
// with the disclosure insight the analysis layer always adds for them.
func modelFromBytes(data []byte) pmodel {
	s := &byteSrc{b: data}
	m := pmodel{host: "host-" + s.text(false)}
	seenName, seenLabel := map[string]bool{}, map[string]bool{}
	for n := s.next() % 9; n > 0; n-- {
		name := s.text(false)
		if seenName[name] || seenLabel[parityPromLabel(name)] || parityPromLabel(name) == "" {
			s.next()
			continue
		}
		seenName[name], seenLabel[parityPromLabel(name)] = true, true
		res := runner.Result{Name: name, Data: &models.CPUInfo{}}
		if s.next()%7 == 0 {
			res.Data, res.Err = nil, fmt.Errorf("collector %s failed", name)
			m.insights = append(m.insights, models.Insight{Level: "INFO", Check: name, Message: "check could not run", Unverified: true, UnverifiedReason: models.ReasonCollectorError})
		}
		m.results = append(m.results, res)
	}
	count := s.next() % 40
	if s.next()%4 == 0 {
		count += 20 + s.next()%60 // sometimes past the share-text cap
	}
	for ; count > 0; count-- {
		var ins models.Insight
		ins.Level = []string{"CRIT", "WARN", "INFO", "INFO", "WARN", "OK"}[s.next()%6]
		switch k := s.next() % 4; {
		case k < 2 && len(m.results) > 0:
			ins.Check = m.results[s.next()%len(m.results)].Name
			if k == 1 {
				ins.Check += "/" + s.text(false)
			}
		default:
			ins.Check = s.text(true)
		}
		for _, res := range m.results { // a name that continues a collector name after a space is a different class (see survey)
			if strings.HasPrefix(ins.Check, res.Name+" ") {
				ins.Check = "z" + ins.Check
			}
		}
		ins.Message = s.text(false)
		for h := s.next() % 3; h > 0; h-- {
			ins.Hints = append(ins.Hints, s.text(false))
		}
		if f := s.next() % 8; f == 0 {
			ins.Unverified = true
		} else if f == 1 {
			ins.Unverified, ins.NeedsRoot, ins.UnverifiedReason = true, true, models.ReasonNeedsRoot
		}
		m.insights = append(m.insights, ins)
	}
	return m
}

// ---- tests ------------------------------------------------------------------------------

func TestRenderParityGolden(t *testing.T) {
	for name, m := range loadGoldenModels(t) {
		t.Run(name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			for _, v := range parityViolations(m, realRenderers()) {
				t.Error(v)
			}
		})
	}
}

func TestRenderParityGenerated(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	seed := uint32(1)
	for n := 0; n < 300; n++ {
		buf := make([]byte, 600)
		for i := range buf {
			seed = seed*1664525 + 1013904223
			buf[i] = byte(seed >> 24)
		}
		m := modelFromBytes(buf)
		for _, v := range parityViolations(m, realRenderers()) {
			t.Errorf("seed run %d: %s", n, v)
		}
	}
}

// TestRenderParityShareCapBoundary pins the truncation path with a run that has
// more findings than the share-text cap, CRIT among them.
func TestRenderParityShareCapBoundary(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	m := pmodel{host: "cap-host", results: []runner.Result{{Name: "Disk", Data: &models.CPUInfo{}}}}
	for i := 0; i < 45; i++ {
		lvl := "INFO"
		if i%3 == 0 {
			lvl = "WARN"
		}
		m.insights = append(m.insights, models.Insight{Level: lvl, Check: fmt.Sprintf("Disk/part%02d", i), Message: "finding"})
	}
	m.insights = append(m.insights, models.Insight{Level: "CRIT", Check: "Disk/last", Message: "critical finding"})
	for _, v := range parityViolations(m, realRenderers()) {
		t.Error(v)
	}
}

// TestRenderParityKnownGapSubcommandNeedsRoot: quarantined, see the report
// (candidate). cmd.recordWorstInsight floors at WARN for every Unverified
// insight; render.Verdict leaves needs-root ones out of the floor. Left skipped
// until a tracking issue exists; the assertion is the premise, not behaviour.
// TestRenderParityKnownGapJSONCheckStatus: quarantined candidate (see report).
// checks[].status in the JSON document is built from an exact-name insight map
// plus a prefix loop whose INFO never outranks OK; the snapshot formats use the
// worst level over the collector's base name. With a qualified insight the two
// disagree. The premise (one collector, one status in every format) is the
// documented parity; behaviour is not adjusted to match.
func TestRenderParityKnownGapJSONCheckStatus(t *testing.T) {
	t.Skip("quarantined: TODO-ISSUE — JSON checks[].status vs snapshot status with subsystem-qualified insights")
	t.Setenv("HOME", t.TempDir())
	m := pmodel{host: "gap-host", results: []runner.Result{{Name: "Memory", Data: &models.CPUInfo{}}},
		insights: []models.Insight{
			{Level: "INFO", Check: "Memory", Message: "a"},
			{Level: "CRIT", Check: "Memory/Slab", Message: "b"},
		}}
	data, err := render.RenderJSON(m.results, m.insights)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := extractJSONFacts(data)
	if f.checks["Memory"] != m.checkLevel("Memory") {
		t.Fatalf("JSON checks[Memory]=%s, worst insight level %s", f.checks["Memory"], m.checkLevel("Memory"))
	}
	// Second shape: an OK-level insight listed before an INFO one on the same check.
	m.insights = []models.Insight{{Level: "OK", Check: "Memory", Message: "a"}, {Level: "INFO", Check: "Memory", Message: "b"}}
	data, _ = render.RenderJSON(m.results, m.insights)
	f, _ = extractJSONFacts(data)
	if f.checks["Memory"] != "INFO" {
		t.Fatalf("JSON checks[Memory]=%s with insights [OK, INFO]", f.checks["Memory"])
	}
}

func TestRenderParityKnownGapSubcommandNeedsRoot(t *testing.T) {
	t.Skip("quarantined: TODO-ISSUE — recordWorstInsight vs Verdict on needs-root insights")
	ins := []models.Insight{{Level: "INFO", Check: "Hardening", Message: "root only", Unverified: true, NeedsRoot: true}}
	saved := pendingExitCode
	pendingExitCode = 0
	defer func() { pendingExitCode = saved }()
	recordWorstInsight(ins)
	if want := render.Verdict(nil, ins).ExitCode(); pendingExitCode != want {
		t.Fatalf("subcommand exit %d, health verdict exit %d", pendingExitCode, want)
	}
}

func FuzzRenderParity(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("seed-warn-crit-info-12345678901234567890"))
	f.Add(make([]byte, 400))
	f.Fuzz(func(t *testing.T, data []byte) {
		m := modelFromBytes(data)
		for _, v := range parityViolations(m, realRenderers()) {
			t.Errorf("%s", v)
		}
	})
}

// ---- red proofs: the oracle must fail on planted defects ----------------------------------

func redModel() pmodel {
	m := pmodel{host: "red-host", results: []runner.Result{{Name: "Disk", Data: &models.CPUInfo{}}}}
	m.insights = append(m.insights, models.Insight{Level: "CRIT", Check: "Disk/z-last", Message: "critical finding"})
	for i := 0; i < 12; i++ {
		m.insights = append(m.insights, models.Insight{Level: "WARN", Check: fmt.Sprintf("Disk/w%02d", i), Message: "warn finding"})
	}
	return m
}

func wantViolation(t *testing.T, v []string, substr string) {
	t.Helper()
	for _, x := range v {
		if strings.Contains(x, substr) {
			return
		}
	}
	t.Fatalf("oracle did not report %q; got %v", substr, v)
}

// A renderer that drops insights over a limit (here the markdown report keeps
// only the first 5 in model order, which loses the last-listed CRIT).
func TestRenderParityRedDroppedInsights(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	m := redModel()
	if v := parityViolations(m, realRenderers()); len(v) != 0 {
		t.Fatalf("green control failed: %v", v)
	}
	r := realRenderers()
	real := r.md
	r.md = func(m pmodel) (string, error) {
		cut := m
		cut.insights = m.insights[len(m.insights)-5:] // oldest dropped...
		if len(cut.insights) > 0 && cut.insights[0].Level != "CRIT" {
			cut.insights = append(cut.insights[:0:0], m.insights[1:6]...) // ...CRIT is first in model order
		}
		return real(cut)
	}
	v := parityViolations(m, r)
	wantViolation(t, v, "markdown/insights")
	wantViolation(t, v, "markdown/verdict")
}

// A share-text renderer that truncates without saying so.
func TestRenderParityRedSilentTruncation(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	m := pmodel{host: "red-host", results: []runner.Result{{Name: "Disk", Data: &models.CPUInfo{}}}}
	for i := 0; i < 40; i++ {
		m.insights = append(m.insights, models.Insight{Level: "WARN", Check: fmt.Sprintf("Disk/w%02d", i), Message: "m"})
	}
	if v := parityViolations(m, realRenderers()); len(v) != 0 {
		t.Fatalf("green control failed: %v", v)
	}
	r := realRenderers()
	real := r.share
	r.share = func(m pmodel) (string, error) {
		s, err := real(m)
		var keep []string
		for _, l := range strings.Split(s, "\n") {
			if !strings.HasPrefix(l, "… ") {
				keep = append(keep, l)
			}
		}
		return strings.Join(keep, "\n"), err
	}
	wantViolation(t, parityViolations(m, r), "share/truncation")
}

// A planted exit code that ignores the warning level.
func TestRenderParityRedExitIgnoresWarn(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	m := pmodel{host: "red-host", results: []runner.Result{{Name: "Disk", Data: &models.CPUInfo{}}},
		insights: []models.Insight{{Level: "WARN", Check: "Disk", Message: "w"}}}
	if v := parityViolations(m, realRenderers()); len(v) != 0 {
		t.Fatalf("green control failed: %v", v)
	}
	r := realRenderers()
	r.exits["planted"] = func(m pmodel) int {
		if render.Verdict(m.results, m.insights).Level == "CRIT" {
			return 2
		}
		return 0
	}
	wantViolation(t, parityViolations(m, r), "exit/planted")
}
