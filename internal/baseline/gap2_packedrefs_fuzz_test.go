package baseline

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzGap2PackedRefs: the answer is a hash that the file really gives for ref.
func FuzzGap2PackedRefs(f *testing.F) {
	sha := strings.Repeat("ab", 20)
	f.Add("# pack-refs with: peeled fully-peeled sorted\n"+sha+" refs/heads/main\n^"+sha+"\n", "refs/heads/main")
	f.Add(sha+" refs/tags/v1\r\n"+sha+" refs/heads/x y\n", "refs/tags/v1")
	f.Fuzz(func(t *testing.T, body, ref string) {
		d := t.TempDir()
		w := func(s string) (string, error) {
			if err := os.WriteFile(filepath.Join(d, "packed-refs"), []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
			return resolvePackedRef(d, ref)
		}
		if len(body) > 60000 {
			t.Skip()
		}
		got, err := w(body)
		if err == nil {
			ok := false
			for _, l := range strings.Split(body, "\n") {
				p := strings.Fields(l)
				ok = ok || (len(p) == 2 && p[0] == got && p[1] == ref)
			}
			if !ok || strings.Trim(got, "0123456789abcdef") != "" {
				t.Fatalf("hash %q not given for %q in %q", got, ref, body)
			}
			if ref != "refs/heads/zz" {
				if g2, e2 := w("# c\n" + strings.Repeat("0", 40) + " refs/heads/zz\n" + body); e2 != nil || g2 != got {
					t.Fatalf("another ref changed the answer: %q %v", g2, e2)
				}
			}
		}
		if rel, err := refRelPath(d, ref); err == nil && (!filepath.IsLocal(rel) || !strings.HasPrefix(filepath.ToSlash(rel), "refs/")) {
			t.Fatalf("ref %q leaves the git dir: %q", ref, rel)
		}
	})
}
