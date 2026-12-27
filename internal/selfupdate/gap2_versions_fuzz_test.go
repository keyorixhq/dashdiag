package selfupdate

import (
	"math/big"
	"regexp"
	"strings"
	"testing"
)

var gap2Plain = regexp.MustCompile(`^v?[0-9]{1,15}\.[0-9]{1,15}(\.[0-9]{1,15})?$`)

// FuzzGap2Versions: ordering is consistent and an older release is never newer.
func FuzzGap2Versions(f *testing.F) {
	f.Add("v2.9.0", "v2.10.0")
	f.Add("2.10", "v2.10.0")
	f.Add("v2.9.0-41-g5b8fabd7", "v2.10.0")
	f.Add("dev", "v1.0.0-rc1")
	f.Add("v0.0.99999999999999999999", "v1.2")
	f.Fuzz(func(t *testing.T, a, b string) {
		if CompareVersions(a, b) != -CompareVersions(b, a) || CompareVersions(a, a) != 0 {
			t.Fatalf("inconsistent order for %q %q", a, b)
		}
		if IsNewer(a, b) && IsNewer(b, a) {
			t.Fatalf("both newer: %q %q", a, b)
		}
		if (isCleanRelease(a) || isCleanRelease(b)) && !(gap2Plain.MatchString(strings.TrimSpace(a)) || gap2Plain.MatchString(strings.TrimSpace(b))) && len(a) < 16 && len(b) < 16 {
			t.Fatalf("clean release accepted for %q / %q", a, b)
		}
		if gap2Plain.MatchString(a) && gap2Plain.MatchString(b) {
			pa, pb := strings.Split(strings.TrimPrefix(a, "v"), "."), strings.Split(strings.TrimPrefix(b, "v"), ".")
			want := 0
			for i := 0; i < 3 && want == 0; i++ {
				x, y := new(big.Int), new(big.Int)
				if i < len(pa) {
					x.SetString(pa[i], 10)
				}
				if i < len(pb) {
					y.SetString(pb[i], 10)
				}
				want = x.Cmp(y)
			}
			if got := CompareVersions(a, b); got != want {
				t.Fatalf("CompareVersions(%q,%q)=%d want %d", a, b, got, want)
			}
			if IsNewer(a, b) != (want < 0) {
				t.Fatalf("IsNewer(%q,%q)=%v", a, b, IsNewer(a, b))
			}
		}
	})
}
