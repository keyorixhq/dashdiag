//go:build linux

package cmd

// Unverified-honesty oracle (DDAUDIT-2), part 4: what is asserted for one faulted
// collector run, and the matrix that runs every (collector, input, mode) cell.
//
// The honesty assertions are made only for modes where the injected condition is
// unambiguously "the data could not be read or measured": deny, io-error, part-way,
// timeout and garbage. An absent file, an absent tool, an empty or a shortened read
// can be a legitimate host state for an optional input, so for those modes only the
// agreement assertions (surfaces, exit code, baseline diff) are made.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"

	"github.com/keyorixhq/dashdiag/internal/baseline"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/render"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

// ddHonestyMode reports whether the honesty assertions apply to the mode.
func ddHonestyMode(m faultMode) bool {
	switch m {
	case modeDeny, modeIOError, modePartError, modeTimeout, modeGarbage:
		return true
	}
	return false
}

// ddReasons is the set of coverage reasons that fit a mode.
func ddReasons(m faultMode) map[string]bool {
	switch m {
	case modeDeny:
		return map[string]bool{models.ReasonNeedsRoot: true, models.ReasonUnreadable: true, models.ReasonCollectorError: true, models.ReasonParse: true}
	case modeIOError:
		return map[string]bool{models.ReasonUnreadable: true, models.ReasonCollectorError: true, models.ReasonParse: true}
	case modePartError:
		return map[string]bool{models.ReasonUnreadable: true, models.ReasonCollectorError: true, models.ReasonParse: true}
	case modeTimeout:
		return map[string]bool{models.ReasonTimeout: true}
	case modeGarbage:
		return map[string]bool{models.ReasonParse: true, models.ReasonCollectorError: true}
	}
	return nil
}

// ddAllClear are the sentences that say a run had nothing wrong and nothing unchecked.
var ddAllClear = []string{
	"all checks passed", "system healthy", "system is healthy", "checks passed",
	"remained healthy", "currently healthy", "dashdiag ok", "verdict: ok",
}

// ddCell is one injected fault and the run it produced.
type ddCell struct {
	collector string
	in        inputID
	mode      faultMode
}

func (c ddCell) key() string { return c.collector + "|" + c.in.String() + "|" + c.mode.String() }

func (c ddCell) hash() string {
	h := sha256.Sum256([]byte(c.key()))
	return hex.EncodeToString(h[:6])
}

// ddViolation is one failed assertion; Kind is the assertion's name.
type ddViolation struct {
	Kind, Detail string
}

// ddSurfaces renders m through every text surface.
func ddSurfaces(m pmodel, rr parityRenderers) map[string]string {
	defer platform.SetIdentity(m.host, parityOS)()
	out := map[string]string{}
	if b, err := rr.json(m); err == nil {
		out["json"] = string(b)
	}
	if s, err := rr.text(m); err == nil {
		out["text"] = s
	}
	if s, err := rr.md(m); err == nil {
		out["markdown"] = s
	}
	if s, err := rr.html(m); err == nil {
		out["html"] = s
	}
	if s, err := rr.share(m); err == nil {
		out["share"] = s
	}
	if s, err := rr.prom(m); err == nil {
		out["prometheus"] = s
	}
	if l, _, err := rr.nag(m); err == nil {
		out["nagios"] = l
	}
	if b, err := render.RenderYAML(m.results, m.insights); err == nil {
		out["yaml"] = string(b)
	}
	return out
}

// ddYAMLAgrees checks that the YAML and JSON documents carry the same checks.
func ddYAMLAgrees(js, ym string) string {
	var j, y any
	if err := json.Unmarshal([]byte(js), &j); err != nil {
		return "json does not parse"
	}
	if err := yaml.Unmarshal([]byte(ym), &y); err != nil {
		return "yaml does not parse"
	}
	norm := func(v any) map[string]any {
		b, _ := json.Marshal(v)
		var o map[string]any
		_ = json.Unmarshal(b, &o)
		return o
	}
	project := func(doc map[string]any) []string {
		checks, _ := doc["checks"].([]any)
		out := make([]string, 0, len(checks)+2)
		for _, c := range checks {
			cm, _ := c.(map[string]any)
			out = append(out, fmt.Sprint(cm["name"], "=", cm["status"], "/", cm["coverage"], "/", cm["coverage_reason"]))
		}
		for _, k := range []string{"verdict", "exit_code"} {
			out = append(out, fmt.Sprint(k, "=", doc[k]))
		}
		return out
	}
	if pj, py := project(norm(j)), project(norm(y)); !reflect.DeepEqual(pj, py) {
		return fmt.Sprintf("yaml %v vs json %v", py, pj)
	}
	return ""
}

// ddAssert runs every assertion for one faulted run. base is the unfaulted run it is
// compared with. rr are the renderers under test.
func ddAssert(c ddCell, base, r ddRun, rr parityRenderers, root bool) []ddViolation {
	var v []ddViolation
	bad := func(kind, f string, a ...any) { v = append(v, ddViolation{kind, fmt.Sprintf(f, a...)}) }
	m := pmodel{host: "dd-host", results: []runner.Result{r.res}, insights: r.ins}
	bm := pmodel{host: "dd-host", results: []runner.Result{base.res}, insights: base.ins}

	// (d) every surface, the exit code and the verdict agree.
	// A result with no usable data and no error is left out of checks[] by design; that
	// silence is what the honesty assertion below is about, so the per-check parity
	// lines are not repeated for it.
	omitted := r.res.Err == nil && r.res.Absent == "" && (r.res.Data == nil || !runner.IsAvailable(r.res.Data))
	for _, p := range parityViolations(m, rr) {
		if omitted && strings.Contains(p, "/checks:") {
			continue
		}
		bad("surface", "%s", p)
	}
	surf := ddSurfaces(m, rr)
	if j, y := surf["json"], surf["yaml"]; j != "" && y != "" {
		if d := ddYAMLAgrees(j, y); d != "" {
			bad("surface", "yaml: %s", d)
		}
	}

	// (e) a transition into or out of Unverified is never an improvement.
	snapBase, snapFault := baseline.BuildSnapshot(bm.results, bm.insights), baseline.BuildSnapshot(m.results, m.insights)
	if ddHonestyMode(c.mode) {
		for _, d := range append(baseline.ComputeDiff(snapBase, snapFault), baseline.ComputeDiff(snapFault, snapBase)...) {
			if d.Improved && (d.Unverified || ddOwnsUnverified(m, d.Name)) {
				bad("diff", "check %q read as an improvement across an unverified state", d.Name)
			}
		}
	}

	if !ddHonestyMode(c.mode) {
		return v
	}

	// (b) an Unverified insight exists with a reason that fits the mode. Reasons the
	// unfaulted run already had (a bundle gap, say) are not the injection's.
	reasons, baseReasons := ddReasonSet(m, c.collector), ddReasonSet(bm, c.collector)
	// (a) the collector is not presented as fully checked and clean.
	if len(reasons) == 0 {
		bad("honesty", "no unverified insight and no not-checked coverage for the check (level %s)", m.checkLevel(c.collector))
	}
	allowed := ddReasons(c.mode)
	var added []string
	for rs := range reasons {
		// not_recorded is the bundle lacking an input a changed read path needed.
		if !baseReasons[rs] && rs != models.ReasonNotRecorded {
			added = append(added, rs)
		}
	}
	sort.Strings(added)
	fit := len(added) == 0
	for _, rs := range added {
		if allowed[rs] {
			fit = true
		}
		if rs == models.ReasonNeedsRoot && (c.mode != modeDeny || root) {
			bad("reason", "needs_root for mode %s (root=%v)", c.mode, root)
		}
	}
	if !fit {
		bad("reason", "reasons %v do not fit mode %s", added, c.mode)
	}

	// (c) the verdict floors unless the only cause is needs-root.
	floors := false
	for rs := range reasons {
		if rs != models.ReasonNeedsRoot {
			floors = true
		}
	}
	vi := render.Verdict(m.results, m.insights)
	if floors && vi.ExitCode() < 1 {
		bad("floor", "verdict exit %d with reasons %v", vi.ExitCode(), ddKeys(reasons))
	}
	if floors {
		for name, s := range surf {
			low := strings.ToLower(s)
			for _, ph := range ddAllClear {
				if strings.Contains(low, ph) && name != "json" && name != "yaml" {
					bad("honesty", "%s carries %q on a floored run", name, ph)
				}
			}
		}
	}
	return v
}

// ddReasonSet is the set of not-checked reasons the coverage derivation gives one check.
func ddReasonSet(m pmodel, collector string) map[string]bool {
	out := map[string]bool{}
	for _, cc := range render.Coverage(m.results, m.insights).Checks {
		if cc.Name != collector {
			continue
		}
		if cc.Coverage == models.CoverageNotChecked {
			out[cc.Reason] = true
		}
		for _, sc := range cc.NotCheckedSubchecks {
			out[sc.Reason] = true
		}
	}
	return out
}

func ddOwnsUnverified(m pmodel, collector string) bool {
	for _, i := range m.insights {
		if i.Unverified && parityBase(i.Check) == collector {
			return true
		}
	}
	return false
}

func ddKeys(m map[string]bool) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

// ddCounts is what the matrix actually did, for the non-vacuity floors.
type ddCounts struct {
	Collectors, Inputs, Cells, Hit, Loaded, Changed, Asserted int
	ByMode                                                    map[string]int
	Surfaces                                                  map[string]int
	Skipped                                                   int
}

// ddOutcome is one cell's result.
type ddOutcome struct {
	cell ddCell
	v    []ddViolation
}

// ddRunMatrix injects every applicable fault into every collector of the bundle and
// returns the violations found. keep decides which collectors run (nil = all).
func ddRunMatrix(t testing.TB, tree *bundleTree, rr parityRenderers, keep func(string) bool) ([]ddOutcome, ddCounts) {
	t.Helper()
	b := tree.bundle(t)
	world := newDDWorld(t, tree)
	root := os.Geteuid() == 0
	cnt := ddCounts{ByMode: map[string]int{}, Surfaces: map[string]int{}}
	var out []ddOutcome
	for _, name := range ddCollectorNames(b) {
		if keep != nil && !keep(name) {
			continue
		}
		bl, ok := ddMakeBaseline(b, name)
		if !ok {
			continue
		}
		cnt.Collectors++
		for _, in := range bl.inputs {
			cnt.Inputs++
			for m := faultMode(0); m < numModes; m++ {
				if !applies(in.Kind, m) {
					continue
				}
				in := in
				c := ddCell{name, in, m}
				var r, base ddRun
				if ddWrapperOnly(in.Kind, m) {
					if !bl.faithful {
						cnt.Skipped++
						continue
					}
					r, _ = ddReplayWrapped(b, name, &in, m)
					base = bl.wrapped
					if r.fsrc.hits == 0 {
						cnt.Skipped++
						continue
					}
				} else {
					fb, found := world.bundleWith(in, m)
					if !found {
						cnt.Skipped++
						continue
					}
					r, _ = ddReplayPlain(fb, name)
					base = bl.plain
				}
				cnt.Cells++
				cnt.Hit++
				cnt.ByMode[m.String()]++
				if !ddChanged(bl, base, r) {
					continue
				}
				cnt.Changed++
				if ddHonestyMode(m) {
					cnt.Asserted++
				}
				for s := range ddSurfaces(pmodel{host: "dd-host", results: []runner.Result{r.res}, insights: r.ins}, rr) {
					cnt.Surfaces[s]++
				}
				if vs := ddAssert(c, base, r, rr, root); len(vs) > 0 {
					out = append(out, ddOutcome{c, vs})
				}
			}
		}
	}
	return out, cnt
}
