//go:build linux

package cmd

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/render"
)

var jsonFiniteNum = regexp.MustCompile(`[0-9]+(\.[0-9]+)?`)

func jsonFiniteBlobs(bt *bundleTree) []string {
	var ks []string
	for k, v := range bt.m {
		if strings.HasSuffix(k, "index.json") || k == "manifest.json" || strings.HasSuffix(k, "statfs.json") || len(v) == 0 || len(v) > 200000 || !jsonFiniteNum.Match(v) {
			continue
		}
		if strings.HasPrefix(k, "files/") || strings.HasPrefix(k, "commands/") {
			ks = append(ks, k)
		}
	}
	sort.Strings(ks)
	return ks
}

// jsonFiniteOffenders returns the collectors whose result cannot be encoded, and the
// error of the whole report.
func jsonFiniteOffenders(t testing.TB, bt *bundleTree) (bad []string, err error) {
	results, ins, _ := replayBundle(bt.bundle(t), false, true, false, false)
	out, err := render.RenderJSON(results, ins)
	if err == nil && !json.Valid(out) {
		err = fmt.Errorf("invalid JSON")
	}
	if err != nil {
		for _, r := range results {
			if _, e := json.Marshal(r.Data); e != nil {
				bad = append(bad, r.Name)
			}
		}
	}
	return bad, err
}

func jsonFiniteTree(t testing.TB, seam bool) *bundleTree {
	if seam {
		return seamTree(t)
	}
	return goldenTree(t, fxNonroot)
}

// FuzzReportJSONFinite: whatever a host file or tool prints, the report can be
// encoded. sel picks the input, n the number in it, val the replacement.
func FuzzReportJSONFinite(f *testing.F) {
	vals := []string{"nan", "inf", "-inf", "1e999", "-1", "0", "18446744073709551616", "0x1p-2", "1_0", ""}
	f.Add(uint16(0), uint16(0), uint8(0), "")
	f.Add(uint16(40), uint16(3), uint8(4), "x")
	f.Add(uint16(90), uint16(1), uint8(6), "\x00")
	f.Add(uint16(7), uint16(2), uint8(200), "1e308")
	f.Fuzz(func(t *testing.T, sel, n uint16, v uint8, raw string) {
		bt := jsonFiniteTree(t, sel&1 == 1)
		ks := jsonFiniteBlobs(bt)
		k := ks[int(sel>>1)%len(ks)]
		b := bt.m[k]
		loc := jsonFiniteNum.FindAllIndex(b, -1)
		at := loc[int(n)%len(loc)]
		rep := raw
		if v < 128 {
			rep = vals[int(v)%len(vals)]
		}
		if len(rep) > 4096 {
			return
		}
		bt.m[k] = []byte(string(b[:at[0]]) + rep + string(b[at[1]:]))
		bad, err := jsonFiniteOffenders(t, bt)
		if err == nil {
			return
		}
		for _, c := range bad {
			t.Fatalf("collector %q breaks the JSON report: %v; input %s, number %q -> %q", c, err, k, b[at[0]:at[1]], rep)
		}
		if len(bad) == 0 {
			t.Fatalf("report cannot be encoded and no collector is to blame: %v; input %s -> %q", err, k, rep)
		}
	})
}
