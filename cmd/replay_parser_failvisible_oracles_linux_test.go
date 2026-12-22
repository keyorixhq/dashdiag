//go:build linux

package cmd

import (
	"crypto/sha256"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// pfvKnownOpen lists, per oracle and seam, the open hits the survey found. The
// tests assert the set EXACTLY: a new hit fails, and so does a fixed one (drop
// the entry when a hit is closed). Classification and detail are kept in the
// project's findings tracking, not here.
//
// For oracle 3 the entry is "all" (every listed cut) or a count of cuts.
var pfvKnownOpen = map[string]map[string][]string{
	"O2": {
		"thermal-zone":        {"binary-noise", "html-error", "json-object", "localized", "other-version", "random-words"},
		"smartctl-attributes": {"binary-noise", "html-error", "json-object", "localized", "other-version", "random-words"},
	},
	"O3": {
		"thermal-zone":        nil, // filled by seam-level check below: any cut may hit
		"edac-ce-count":       nil,
		"smartctl-attributes": nil,
		"smartctl-health":     nil,
	},
	"O4": {
		"thermal-zone":    {"thousands-separator"},
		"smartctl-health": {"tabs-for-spaces", "localized-header-words"},
	},
}

func pfvOpen(oracle, seam string) bool {
	_, ok := pfvKnownOpen[oracle][seam]
	return ok
}

func TestPFVNoSilentZero(t *testing.T) {
	for _, s := range pfvSeams() {
		got := pfvNoSilentZero(s, pfvShapes)
		want := pfvKnownOpen["O2"][s.name]
		if !pfvSameShapes(got, want) {
			t.Errorf("seam %s: silent-zero shapes = %v, known-open = %v", s.name, got, want)
		}
	}
}

func TestPFVPrefixMonotonicity(t *testing.T) {
	for _, s := range pfvSeams() {
		got := pfvPrefixViolations(s, s.golden, pfvCuts(s.golden))
		if pfvOpen("O3", s.name) != (len(got) > 0) {
			t.Errorf("seam %s: %d prefix violations (known-open=%v): first=%v", s.name, len(got), pfvOpen("O3", s.name), first(got))
		}
	}
}

func TestPFVFormatVariants(t *testing.T) {
	for _, s := range pfvSeams() {
		got := pfvVariantViolations(s, s.golden, pfvTransforms())
		want := pfvKnownOpen["O4"][s.name]
		if !pfvSameShapes(got, want) {
			t.Errorf("seam %s: variant violations = %v, known-open = %v", s.name, got, want)
		}
	}
}

// pfvSameShapes treats nil and empty slices as equal.
func pfvSameShapes(got, want []string) bool {
	if len(got) == 0 && len(want) == 0 {
		return true
	}
	return reflect.DeepEqual(got, want)
}

func first(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

// Positive control: every seam must really extract data from its golden text,
// so "no records" can never pass the oracles vacuously.
func TestPFVGoldenProducesRecords(t *testing.T) {
	for _, s := range pfvSeams() {
		v := pfvRun(s, s.golden)
		if s.records(nil) != -1 && v.records == 0 {
			t.Errorf("seam %s: golden produced no records — harness vacuous", s.name)
		}
		if v.sev == 0 {
			t.Errorf("seam %s: golden verdict is OK — monotonicity would be vacuous", s.name)
		}
	}
}

// ── red proofs: planted parsers ───────────────────────────────────────────────────

// plantedZero understands nothing and reports healthy for any text.
func plantedZero() pfvSeam {
	return pfvSeam{name: "planted-zero", golden: "ERR a\nERR b\n",
		run: func(string) pfvVerdict { return pfvVerdict{} }}
}

// plantedTrunc counts lines that start with "ERR " (so a truncated trailing
// line "ERR" counts as zero errors) and reports WARN for >=1; no unknown signal.
// With fix=true it requires the "END" footer and reports unknown without it.
func plantedTrunc(fix bool) pfvSeam {
	return pfvSeam{name: "planted-trunc", golden: "ok\nERR disk\nEND\n",
		run: func(text string) pfvVerdict {
			v := pfvVerdict{}
			for _, l := range strings.Split(text, "\n") {
				if strings.HasPrefix(l, "ERR ") {
					v.records++
				}
			}
			if v.records > 0 {
				v.sev = 1
			}
			if fix && text != "" && !strings.Contains(text, "\nEND\n") {
				v.unk = 1
			}
			return v
		}}
}

func TestPFVRedProofSilentZero(t *testing.T) {
	if got := pfvNoSilentZero(plantedZero(), pfvShapes); len(got) != len(pfvShapes) {
		t.Fatalf("oracle 2 missed the planted zero-record/healthy parser: caught %v of %d shapes", got, len(pfvShapes))
	}
	// green: a parser that reports unknown when it extracts nothing passes
	ok := pfvSeam{name: "planted-visible", golden: "ERR a\n",
		run: func(text string) pfvVerdict {
			if strings.HasPrefix(text, "ERR ") {
				return pfvVerdict{records: 1, sev: 1}
			}
			return pfvVerdict{unk: 1}
		}}
	if got := pfvNoSilentZero(ok, pfvShapes); len(got) != 0 {
		t.Fatalf("oracle 2 flagged a parser that surfaces unknown: %v", got)
	}
}

func TestPFVRedProofTruncatedTrailingLine(t *testing.T) {
	s := plantedTrunc(false)
	got := pfvPrefixViolations(s, s.golden, pfvCuts(s.golden))
	if len(got) == 0 {
		t.Fatal("oracle 3 missed the planted parser that counts a truncated trailing line as zero errors")
	}
	f := plantedTrunc(true)
	if got := pfvPrefixViolations(f, f.golden, pfvCuts(f.golden)); len(got) != 0 {
		t.Fatalf("oracle 3 flagged the fixed parser: %v", got)
	}
}

func TestPFVRedProofVariant(t *testing.T) {
	// planted: only understands "\n", so CRLF silently loses the record.
	s := pfvSeam{name: "planted-crlf", golden: "ERR a\n",
		run: func(text string) pfvVerdict {
			for _, l := range strings.Split(text, "\n") {
				if l == "ERR a" {
					return pfvVerdict{records: 1, sev: 1}
				}
			}
			return pfvVerdict{}
		}}
	if got := pfvVariantViolations(s, s.golden, pfvTransforms()); !reflect.DeepEqual(got, []string{"crlf", "tabs-for-spaces"}) {
		t.Fatalf("oracle 4 on planted CRLF-blind parser: got %v", got)
	}
}

// ── fuzz ──────────────────────────────────────────────────────────────────────────

// FuzzParserFailVisible picks a seam, an oracle and its input (shape / cut /
// transform) from the bytes. Seams with a known-open hit for the chosen oracle
// are skipped (they are asserted exactly by the unit tests above).
func FuzzParserFailVisible(f *testing.F) {
	seams := pfvSeams()
	ts := pfvTransforms()
	f.Add(uint8(0), uint8(0), uint16(0), "lorem ipsum")
	f.Add(uint8(3), uint8(1), uint16(20), "")
	f.Add(uint8(4), uint8(2), uint16(1), "")
	f.Add(uint8(5), uint8(0), uint16(0), "<html>x</html>")
	f.Add(uint8(0), uint8(1), uint16(30), "")
	f.Fuzz(func(t *testing.T, sel, mode uint8, arg uint16, noise string) {
		s := seams[int(sel)%len(seams)]
		switch mode % 3 {
		case 0:
			if pfvOpen("O2", s.name) || s.records(nil) == -1 || strings.TrimSpace(noise) == "" || strings.ContainsAny(noise, "0123456789") {
				// digits: a bare "0" is a valid record (zero count), not noise
				return
			}
			ref := pfvRun(s, s.golden)
			v := pfvRun(s, noise)
			if v.records == 0 && v.sev == 0 && !v.visibleVs(ref) {
				t.Fatalf("silent zero: seam=%s noise-sha=%s", s.name, fuzzSum(noise))
			}
		case 1:
			if pfvOpen("O3", s.name) {
				return
			}
			cuts := pfvCuts(s.golden)
			if len(cuts) == 0 {
				return
			}
			p := cuts[int(arg)%len(cuts)]
			if got := pfvPrefixViolations(s, s.golden, []string{p}); len(got) > 0 {
				t.Fatalf("prefix better than full: seam=%s cut=%s", s.name, got[0])
			}
		default:
			tr := ts[int(arg)%len(ts)]
			if got := pfvVariantViolations(s, s.golden, []pfvTransform{tr}); len(got) > 0 && !contains(pfvKnownOpen["O4"][s.name], tr.name) {
				t.Fatalf("variant changed verdict: seam=%s transform=%s", s.name, tr.name)
			}
		}
	})
}

func contains(l []string, x string) bool {
	for _, y := range l {
		if y == x {
			return true
		}
	}
	return false
}

func fuzzSum(s string) string { return fmt.Sprintf("%x", sha256sum(s)) }

func sha256sum(s string) [32]byte { return sha256.Sum256([]byte(s)) }
