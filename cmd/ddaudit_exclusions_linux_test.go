//go:build linux

package cmd

import "sort"

// Unverified-honesty oracle (DDAUDIT-2), part 5: the exclusion table.
//
// Cells the oracle fails today are listed here by hash under a neutral class name.
// The table is checked both ways: a failing cell that is not listed fails the test,
// and a listed cell that no longer fails fails the test, so an entry is deleted in
// the change that fixes it. What each class stands for is recorded privately, not here.

// ddScope says under which identity a listed cell fails.
const (
	scopeAny     = "any"
	scopeRoot    = "root"
	scopeNonRoot = "nonroot"
)

type ddExclusion struct {
	Class string
	Scope string
}

// ddClassOf names the class of a failing cell from the first assertion it fails and
// its mode. A pair outside the table has no class and is never excluded.
func ddClassOf(o ddOutcome) string {
	if len(o.v) == 0 {
		return ""
	}
	return ddClassNames[o.v[0].Kind+"/"+o.cell.mode.String()]
}

var ddClassNames = map[string]string{
	"honesty/deny":     "class-a",
	"honesty/garbage":  "class-b",
	"honesty/io-error": "class-c",
	"honesty/part-way": "class-d",
	"honesty/timeout":  "class-e",
	"reason/garbage":   "class-f",
	"reason/io-error":  "class-g",
	"reason/part-way":  "class-h",
	"reason/timeout":   "class-i",
}

// ddExclusions lists the failing cells by hash. See the file comment.
var ddExclusions = map[string]ddExclusion{
	"00ae407f572e": {"class-b", scopeAny},
	"00c4f0fb349c": {"class-e", scopeAny},
	"030cdc7a9988": {"class-i", scopeAny},
	"09d126799729": {"class-e", scopeRoot},
	"0c34af484582": {"class-i", scopeAny},
	"103a40a06868": {"class-c", scopeAny},
	"11a30533bc97": {"class-b", scopeAny},
	"1840a589817a": {"class-a", scopeAny},
	"18ecdf255414": {"class-b", scopeAny},
	"19b91b98a614": {"class-c", scopeAny},
	"1c12fb8636f5": {"class-b", scopeAny},
	"1ef09a1331e5": {"class-b", scopeAny},
	"20b4b1c34a8b": {"class-d", scopeAny},
	"21bfcae35d95": {"class-b", scopeAny},
	"22656842193b": {"class-c", scopeAny},
	"2490c6ffb277": {"class-c", scopeAny},
	"26497ff34d38": {"class-b", scopeAny},
	"26d651e9c7e7": {"class-b", scopeAny},
	"2a93dc18a440": {"class-a", scopeAny},
	"2ae2521031d2": {"class-i", scopeAny},
	"32012f7a4727": {"class-b", scopeAny},
	"33ab189dad07": {"class-a", scopeAny},
	"3d37bf3b99c5": {"class-b", scopeAny},
	"3e9f52594221": {"class-i", scopeNonRoot},
	"434e83c93e6f": {"class-b", scopeAny},
	"447b85e7190e": {"class-b", scopeAny},
	"4585c27a965a": {"class-b", scopeAny},
	"46bbd1ccd26c": {"class-a", scopeAny},
	"4bff0bcba8e0": {"class-i", scopeAny},
	"4e8a6ddacd4c": {"class-b", scopeAny},
	"575c659154eb": {"class-b", scopeAny},
	"5a027267b793": {"class-b", scopeAny},
	"5a9e2ad7d9e1": {"class-b", scopeAny},
	"5fa4259f9058": {"class-b", scopeAny},
	"6011161d0284": {"class-i", scopeAny},
	"601985491284": {"class-a", scopeAny},
	"6132dde19d63": {"class-d", scopeAny},
	"653187bd0ff3": {"class-i", scopeAny},
	"6b383ba1c234": {"class-d", scopeAny},
	"6d10f22e76aa": {"class-b", scopeAny},
	"7374363546f5": {"class-e", scopeAny},
	"763853675aac": {"class-c", scopeAny},
	"7c1ec0ff1b67": {"class-c", scopeAny},
	"81557fe3f47b": {"class-c", scopeRoot},
	"85f448d15a05": {"class-b", scopeAny},
	"89ace69dcf04": {"class-f", scopeAny},
	"8dda693d104f": {"class-b", scopeRoot},
	"8e4e690a62b6": {"class-g", scopeNonRoot},
	"92ae14784715": {"class-a", scopeAny},
	"93d52acc2245": {"class-b", scopeAny},
	"9b91a7e4b9f5": {"class-b", scopeAny},
	"9c533c2c1b38": {"class-c", scopeAny},
	"9e1dc7a0f369": {"class-c", scopeAny},
	"9fc80d5a0b14": {"class-b", scopeAny},
	"a2fc7ea2fcf0": {"class-a", scopeAny},
	"a3defebe5b4b": {"class-e", scopeAny},
	"a7433f29755b": {"class-b", scopeAny},
	"abd85fee0627": {"class-a", scopeAny},
	"ad9258cf700f": {"class-c", scopeAny},
	"aebc69c1e10d": {"class-d", scopeAny},
	"afe59e3e0df6": {"class-i", scopeAny},
	"b621a380af48": {"class-f", scopeNonRoot},
	"b8015ecfbc16": {"class-a", scopeAny},
	"b86fe99097f8": {"class-c", scopeAny},
	"b8e8372040c8": {"class-e", scopeAny},
	"b9aaee633c76": {"class-b", scopeAny},
	"ba88695459d1": {"class-d", scopeAny},
	"bcaf9dec72bc": {"class-b", scopeAny},
	"c021f8b40989": {"class-i", scopeAny},
	"c278d2830c8d": {"class-b", scopeRoot},
	"c2bc1d65505d": {"class-e", scopeAny},
	"c3595c1851ac": {"class-a", scopeAny},
	"c5f3c753bdd4": {"class-b", scopeAny},
	"c7b5729d52f3": {"class-e", scopeAny},
	"c8a4c3fe9fed": {"class-b", scopeAny},
	"c9dfa3c6a1b2": {"class-h", scopeNonRoot},
	"d010816f94df": {"class-e", scopeAny},
	"d14cb77bd67a": {"class-b", scopeAny},
	"d213973390c9": {"class-a", scopeAny},
	"d5adc0885603": {"class-b", scopeAny},
	"daea85adfb37": {"class-e", scopeAny},
	"dc39f65f37b1": {"class-a", scopeAny},
	"e1fcf5cf9d47": {"class-b", scopeAny},
	"e245721d0c87": {"class-c", scopeAny},
	"e24ce037487a": {"class-b", scopeAny},
	"ecac18e27a25": {"class-b", scopeAny},
	"f13375e3bc5c": {"class-b", scopeAny},
	"f2018cc6db4f": {"class-c", scopeAny},
	"f256dbdb165d": {"class-b", scopeAny},
	"f275144f0961": {"class-b", scopeAny},
	"f8d3cc2a31ad": {"class-c", scopeAny},
}

// ddCompareExclusions returns the failing cells the table does not list, and the
// listed cells (for this identity) that did not fail.
func ddCompareExclusions(table map[string]ddExclusion, out []ddOutcome, root bool) (unexpected, stale []string) {
	failing := map[string]bool{}
	for _, o := range out {
		h := o.cell.hash()
		failing[h] = true
		e, listed := table[h]
		if !listed || !ddScopeApplies(e.Scope, root) || e.Class != ddClassOf(o) {
			unexpected = append(unexpected, h+" "+ddClassOf(o))
		}
	}
	for h, e := range table {
		if ddScopeApplies(e.Scope, root) && !failing[h] {
			stale = append(stale, h+" "+e.Class)
		}
	}
	sort.Strings(unexpected)
	sort.Strings(stale)
	return unexpected, stale
}

func ddScopeApplies(scope string, root bool) bool {
	return scope == scopeAny || (scope == scopeRoot) == root && scope != scopeAny
}
