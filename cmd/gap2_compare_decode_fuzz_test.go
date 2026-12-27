package cmd

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/render"
	"github.com/keyorixhq/dashdiag/internal/share"
	"github.com/keyorixhq/dashdiag/internal/source"
)

func gap2Ctl(s string) bool {
	for _, r := range s {
		if (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f || (r >= 0x80 && r < 0xa0) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return true
		}
	}
	return false
}

// FuzzGap2CompareDecode: a changed status always shows as different, streams add
// up, and no control character reaches the text.
func FuzzGap2CompareDecode(f *testing.F) {
	f.Add([]byte(`{"hostname":"a","checks":[{"name":"Disk","status":"OK"},{"name":"Mem","status":"WARN"}]}`))
	f.Add([]byte(`{"hostname":"a","checks":[]}` + "\n" + `{"hostname":"b\u001b[31m","checks":[{"name":"X","status":"CRIT"}],"insights":[{"level":"CRIT","check":"X","message":"m\u202e"}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		sn, err := readCompareStream(bytes.NewReader(b))
		if err == nil {
			if len(sn) == 0 {
				t.Fatal("no snapshots and no error")
			}
			// every complete stream, twice over, is twice the snapshots
			if tw, err := readCompareStream(bytes.NewReader(append(append(append([]byte{}, b...), '\n'), b...))); err != nil || len(tw) != 2*len(sn) {
				t.Fatalf("twice the stream: %d vs %d (%v)", len(tw), len(sn), err)
			}
			for _, s := range sn {
				if gap2Ctl(s.Hostname) {
					t.Fatalf("control character in hostname %q", s.Hostname)
				}
			}
			a := sn[0]
			seen := map[string]bool{}
			dup := false
			for _, c := range a.Checks {
				dup = dup || seen[c.Name]
				seen[c.Name] = true
				if gap2Ctl(c.Name + c.Status) {
					t.Fatalf("control character in check %q %q", c.Name, c.Status)
				}
			}
			if len(a.Checks) > 0 && !dup {
				c2 := *a
				c2.Checks = append([]compareCheck(nil), a.Checks...)
				k := len(b) % len(c2.Checks)
				c2.Checks[k].Status += "X"
				pair := []*compareSnapshot{a, &c2}
				n := 0
				for _, st := range buildStatusMatrix(pair, collectCheckNames(pair)) {
					if statusesDiffer(st) {
						n++
					}
				}
				if n != 1 {
					t.Fatalf("one changed status shows as %d differences", n)
				}
			}
		}
		_, _ = share.Decode(string(b))
		if back, err := share.Decode("> hi\n" + share.Encode(b) + "\nbye"); err != nil || !bytes.Equal(back, b) {
			if len(b) > 0 {
				t.Fatalf("round trip lost %d bytes: %v", len(b), err)
			}
		}
		var r render.JSONOutput
		if json.Unmarshal(b, &r) == nil {
			if _, err := source.SanitizeTree(&r); err == nil {
				if txt := render.RenderReportText(render.WithDecodeDisclosure(r)); gap2Ctl(txt) {
					t.Fatalf("control character in the report text %q", txt)
				}
			}
		}
	})
}
