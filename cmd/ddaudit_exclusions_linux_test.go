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
	"0165e51bd296": {"class-a", scopeAny},
	"02a89717d2c7": {"class-a", scopeAny},
	"02e350c8e97a": {"class-d", scopeAny},
	"030cdc7a9988": {"class-i", scopeAny},
	"03ef8f2c7b52": {"class-a", scopeAny},
	"09d126799729": {"class-e", scopeRoot},
	"0adbb915600d": {"class-e", scopeAny},
	"0c34af484582": {"class-i", scopeAny},
	"0e56f101596f": {"class-a", scopeAny},
	"0f219fc23a71": {"class-d", scopeAny},
	"100b1090e705": {"class-e", scopeAny},
	"103a40a06868": {"class-c", scopeAny},
	"11a30533bc97": {"class-b", scopeAny},
	"12726a0a7674": {"class-a", scopeAny},
	"1390e810eeba": {"class-d", scopeAny},
	"1840a589817a": {"class-a", scopeAny},
	"18ecdf255414": {"class-b", scopeAny},
	"19b91b98a614": {"class-c", scopeAny},
	"1a35a66ecff0": {"class-d", scopeAny},
	"1a5ba0887f4e": {"class-c", scopeAny},
	"1b8200e066d7": {"class-c", scopeAny},
	"1c12fb8636f5": {"class-b", scopeAny},
	"1ef09a1331e5": {"class-b", scopeAny},
	"20b4b1c34a8b": {"class-d", scopeAny},
	"212d18037947": {"class-a", scopeAny},
	"2142be048912": {"class-b", scopeAny},
	"21bfcae35d95": {"class-b", scopeAny},
	"22656842193b": {"class-c", scopeAny},
	"230e7358b8b2": {"class-d", scopeAny},
	"2490c6ffb277": {"class-c", scopeAny},
	"249335bf71ef": {"class-d", scopeAny},
	"24dd1265fb70": {"class-c", scopeAny},
	"25fa6ae62bbe": {"class-c", scopeAny},
	"26497ff34d38": {"class-b", scopeAny},
	"26a13de4d0f3": {"class-d", scopeAny},
	"26d651e9c7e7": {"class-b", scopeAny},
	"2744e4feef66": {"class-a", scopeAny},
	"29917e1da79b": {"class-d", scopeAny},
	"2a93dc18a440": {"class-a", scopeAny},
	"2ae2521031d2": {"class-i", scopeAny},
	"2aeb4d9fc553": {"class-a", scopeAny},
	"2bcbb524ca15": {"class-e", scopeAny},
	"2d4ba88103a0": {"class-c", scopeAny},
	"32012f7a4727": {"class-b", scopeAny},
	"324faaab4899": {"class-c", scopeAny},
	"33ab189dad07": {"class-a", scopeAny},
	"343e247f39f1": {"class-a", scopeAny},
	"34fa5faf4844": {"class-b", scopeAny},
	"3647283ef830": {"class-e", scopeAny},
	"3872607ff9e6": {"class-d", scopeAny},
	"393911f365b4": {"class-e", scopeAny},
	"394a669b1e26": {"class-e", scopeAny},
	"3c3ec12a1fc1": {"class-e", scopeAny},
	"3d37bf3b99c5": {"class-b", scopeAny},
	"3e9f52594221": {"class-i", scopeNonRoot},
	"4115f87b2642": {"class-d", scopeAny},
	"429c2b6e3856": {"class-c", scopeAny},
	"42fde007496c": {"class-c", scopeAny},
	"434e83c93e6f": {"class-b", scopeAny},
	"447b85e7190e": {"class-b", scopeAny},
	"44ae48719966": {"class-a", scopeAny},
	"4585c27a965a": {"class-b", scopeAny},
	"46bbd1ccd26c": {"class-a", scopeAny},
	"46fe7d7e5ca6": {"class-b", scopeAny},
	"49187f9d5c15": {"class-e", scopeAny},
	"49979c1cf37d": {"class-d", scopeAny},
	"4bff0bcba8e0": {"class-i", scopeAny},
	"4e8a6ddacd4c": {"class-b", scopeAny},
	"5027d67ebaa4": {"class-c", scopeAny},
	"5298a1f8eaaa": {"class-c", scopeAny},
	"545e7ac8077a": {"class-c", scopeAny},
	"55ad8315a490": {"class-c", scopeAny},
	"56a469d4b4a1": {"class-d", scopeAny},
	"575c659154eb": {"class-b", scopeAny},
	"5a027267b793": {"class-b", scopeAny},
	"5a9e2ad7d9e1": {"class-b", scopeAny},
	"5b35b7eaef7a": {"class-e", scopeAny},
	"5b3e162597f6": {"class-b", scopeAny},
	"5b8a4f9bb76c": {"class-a", scopeAny},
	"5d1506510df1": {"class-e", scopeAny},
	"5e925607ca06": {"class-b", scopeAny},
	"5fa4259f9058": {"class-b", scopeAny},
	"6011161d0284": {"class-i", scopeAny},
	"601985491284": {"class-a", scopeAny},
	"6132dde19d63": {"class-d", scopeAny},
	"653187bd0ff3": {"class-i", scopeAny},
	"6604a8ad580c": {"class-a", scopeAny},
	"6819acf1d896": {"class-a", scopeAny},
	"6b107282079e": {"class-c", scopeAny},
	"6b383ba1c234": {"class-d", scopeAny},
	"6d10f22e76aa": {"class-b", scopeAny},
	"6d87c5112ce1": {"class-e", scopeAny},
	"6e23e088ec7f": {"class-c", scopeAny},
	"7004e643ecf3": {"class-c", scopeAny},
	"72b9845381e9": {"class-e", scopeAny},
	"7327ba119aa6": {"class-c", scopeAny},
	"7374363546f5": {"class-e", scopeAny},
	"73eb7ccb7c1c": {"class-a", scopeAny},
	"741168cebfac": {"class-a", scopeAny},
	"763853675aac": {"class-c", scopeAny},
	"76ef555aa5c4": {"class-a", scopeAny},
	"7770de32ee60": {"class-c", scopeAny},
	"79155a591dbf": {"class-c", scopeAny},
	"7977c0262b2f": {"class-a", scopeAny},
	"7b145ae8f0bb": {"class-c", scopeAny},
	"7c1ec0ff1b67": {"class-c", scopeAny},
	"7e4dd954dd44": {"class-c", scopeAny},
	"7e7cb2f3a984": {"class-e", scopeAny},
	"81557fe3f47b": {"class-c", scopeRoot},
	"815fdde7bd72": {"class-d", scopeAny},
	"85f448d15a05": {"class-b", scopeAny},
	"8767764008ef": {"class-d", scopeAny},
	"886e0a1dd832": {"class-a", scopeAny},
	"8900229c40d1": {"class-a", scopeAny},
	"89ace69dcf04": {"class-f", scopeAny},
	"8dda693d104f": {"class-b", scopeRoot},
	"8e4e690a62b6": {"class-g", scopeNonRoot},
	"91ab24646cd0": {"class-b", scopeAny},
	"92ae14784715": {"class-a", scopeAny},
	"936ef832f10a": {"class-d", scopeAny},
	"93d52acc2245": {"class-b", scopeAny},
	"95d8233e3ab8": {"class-c", scopeAny},
	"9a3ce1b52823": {"class-d", scopeAny},
	"9b91a7e4b9f5": {"class-b", scopeAny},
	"9ba13fada5e8": {"class-d", scopeAny},
	"9c533c2c1b38": {"class-c", scopeAny},
	"9e1dc7a0f369": {"class-c", scopeAny},
	"9e760807d7a9": {"class-e", scopeAny},
	"9e9f90634a65": {"class-e", scopeAny},
	"9fc80d5a0b14": {"class-b", scopeAny},
	"a2fc7ea2fcf0": {"class-a", scopeAny},
	"a3cedc7f7370": {"class-d", scopeAny},
	"a3defebe5b4b": {"class-e", scopeAny},
	"a40bbfb42354": {"class-a", scopeAny},
	"a6b3fbd4abbf": {"class-d", scopeAny},
	"a7433f29755b": {"class-b", scopeAny},
	"a82f6c2f68f4": {"class-b", scopeAny},
	"a861e14fe15b": {"class-c", scopeAny},
	"a8db6358bdcc": {"class-a", scopeAny},
	"a908b679076c": {"class-e", scopeAny},
	"a909c34ee91f": {"class-b", scopeAny},
	"ab01cb1042dd": {"class-e", scopeAny},
	"ab06b4edb9da": {"class-a", scopeAny},
	"abd85fee0627": {"class-a", scopeAny},
	"ac289866304b": {"class-c", scopeAny},
	"ad9258cf700f": {"class-c", scopeAny},
	"aebc69c1e10d": {"class-d", scopeAny},
	"afe59e3e0df6": {"class-i", scopeAny},
	"b18dd8a0b359": {"class-e", scopeAny},
	"b2dc3d55fcb0": {"class-e", scopeAny},
	"b4f2c1fd5009": {"class-c", scopeAny},
	"b5b75ce43675": {"class-d", scopeAny},
	"b621a380af48": {"class-f", scopeNonRoot},
	"b8015ecfbc16": {"class-a", scopeAny},
	"b86fe99097f8": {"class-c", scopeAny},
	"b8e8372040c8": {"class-e", scopeAny},
	"b9aaee633c76": {"class-b", scopeAny},
	"ba6c7bde4fb4": {"class-d", scopeAny},
	"ba88695459d1": {"class-d", scopeAny},
	"bbf131856214": {"class-a", scopeAny},
	"bcaf9dec72bc": {"class-b", scopeAny},
	"bdf93c0c6271": {"class-a", scopeAny},
	"c021f8b40989": {"class-i", scopeAny},
	"c080feb48855": {"class-b", scopeAny},
	"c08c24b5d776": {"class-d", scopeAny},
	"c0ffb0fb266c": {"class-c", scopeAny},
	"c278d2830c8d": {"class-b", scopeRoot},
	"c2bc1d65505d": {"class-e", scopeAny},
	"c3595c1851ac": {"class-a", scopeAny},
	"c5f3c753bdd4": {"class-b", scopeAny},
	"c7b5729d52f3": {"class-e", scopeAny},
	"c85495a82676": {"class-e", scopeAny},
	"c8a4c3fe9fed": {"class-b", scopeAny},
	"c9dfa3c6a1b2": {"class-h", scopeNonRoot},
	"cab383a43447": {"class-e", scopeAny},
	"cd5b93db5bfb": {"class-e", scopeAny},
	"cf08cb76de16": {"class-c", scopeAny},
	"d010816f94df": {"class-e", scopeAny},
	"d14cb77bd67a": {"class-b", scopeAny},
	"d1afe1dbf30a": {"class-d", scopeAny},
	"d213973390c9": {"class-a", scopeAny},
	"d4b1ac1e2541": {"class-d", scopeAny},
	"d4fad629d84f": {"class-e", scopeAny},
	"d5adc0885603": {"class-b", scopeAny},
	"d83286f53539": {"class-d", scopeAny},
	"d92246c8f783": {"class-a", scopeAny},
	"da3382a78ae2": {"class-a", scopeAny},
	"daa942c18fbb": {"class-b", scopeAny},
	"daea85adfb37": {"class-e", scopeAny},
	"dc39f65f37b1": {"class-a", scopeAny},
	"e009fc87bb88": {"class-a", scopeAny},
	"e193c7161f05": {"class-c", scopeAny},
	"e1fcf5cf9d47": {"class-b", scopeAny},
	"e245721d0c87": {"class-c", scopeAny},
	"e24ce037487a": {"class-b", scopeAny},
	"e388573e8c55": {"class-c", scopeAny},
	"e567c05d1712": {"class-e", scopeAny},
	"e5854655b9c9": {"class-e", scopeAny},
	"eaf89126b25c": {"class-d", scopeAny},
	"ecac18e27a25": {"class-b", scopeAny},
	"ee4acc7e55ed": {"class-e", scopeAny},
	"eed13aa24a0a": {"class-b", scopeAny},
	"f06acd857cb6": {"class-e", scopeAny},
	"f13375e3bc5c": {"class-b", scopeAny},
	"f2018cc6db4f": {"class-c", scopeAny},
	"f22e846a0437": {"class-e", scopeAny},
	"f256dbdb165d": {"class-b", scopeAny},
	"f275144f0961": {"class-b", scopeAny},
	"f27e33067fc9": {"class-e", scopeAny},
	"f2fef36cafa9": {"class-c", scopeAny},
	"f8d3cc2a31ad": {"class-c", scopeAny},
	"f920532abd34": {"class-c", scopeAny},
	"fbca71a656a0": {"class-a", scopeAny},
	"fefb68107ff0": {"class-e", scopeAny},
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
