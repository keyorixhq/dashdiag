package analysis

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"go.yaml.in/yaml/v4"

	"github.com/keyorixhq/dashdiag/internal/platform"
)

// FuzzGap2Policy: an accepted policy never produces a threshold that cannot trip.
func FuzzGap2Policy(f *testing.F) {
	f.Add([]byte("ram_warn_pct: 70\nram_crit_pct: 90\ndisk_warn_pct: 75\ndeny:\n  - WARN\n"))
	f.Add([]byte("io_await_warn_ms: 1e3\nswap_activity_crit: .inf\ndeny: [crit, \" warn \"]\n"))
	f.Add([]byte("a: &x [1]\nb: *x\ncpu_load_warn_multiplier: 0x10\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		p := filepath.Join(t.TempDir(), "p.yaml")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		r, err := LoadPolicy(p)
		// every top-level key must be one PolicyFile knows
		if err == nil {
			var m map[string]any
			if yaml.Unmarshal(b, &m) == nil {
				known := policyKeyKinds()
				for k := range m {
					if _, ok := known[k]; !ok {
						t.Fatalf("unknown policy key %q accepted", k)
					}
				}
			}
		}
		if err != nil {
			if r != nil {
				t.Fatal("policy and error together")
			}
			return
		}
		r2, err2 := LoadPolicy(p)
		if err2 != nil || !reflect.DeepEqual(r, r2) {
			t.Fatalf("not repeatable: %+v %+v %v", r, r2, err2)
		}
		if _, err := json.Marshal(r); err != nil {
			t.Fatalf("not finite: %v", err)
		}
		v := reflect.ValueOf(*r)
		for i := 0; i < v.NumField(); i++ {
			if v.Field(i).Kind() == reflect.Float64 && v.Field(i).Float() < 0 {
				t.Fatalf("%s=%v accepted", v.Type().Field(i).Name, v.Field(i).Float())
			}
		}
		for _, d := range r.Deny {
			if d != "WARN" && d != "CRIT" {
				t.Fatalf("deny %q accepted", d)
			}
		}
		th := ApplyPolicy(DefaultThresholds(platform.EnvBareMetal), r)
		// warn is never above crit once the defaults are applied
		for _, q := range [][3]any{
			{"ram", th.RAMWarnPct, th.RAMCritPct}, {"disk", th.DiskWarnPct, th.DiskCritPct},
			{"swap", th.SwapWarnPct, th.SwapCritPct}, {"swap_activity", th.SwapActivityWarn, th.SwapActivityCrit},
			{"cpu_load", th.CPULoadWarnMultiplier, th.CPULoadCritMultiplier}, {"io_util", th.IOUtilWarnPctSSD, th.IOUtilCritPctSSD},
			{"ntp", th.NTPOffsetWarnMs, th.NTPOffsetCritMs}, {"fd", th.FDSystemWarnPct, th.FDSystemCritPct},
		} {
			if w, c := q[1].(float64), q[2].(float64); w > c && CheckPolicyAgainst(DefaultThresholds(platform.EnvBareMetal), r) == nil {
				t.Fatalf("%s warn %v above crit %v accepted", q[0], w, c)
			}
		}
		if CheckPolicyAgainst(DefaultThresholds(platform.EnvBareMetal), r) != nil {
			return
		}
		if _, err := json.Marshal(th); err != nil {
			t.Fatalf("thresholds not finite: %v", err)
		}
		if th.RAMCritPct <= 0 || th.RAMCritPct > 100 || th.DiskCritPct <= 0 || th.DiskCritPct > 100 {
			t.Fatalf("unreachable threshold ram=%v disk=%v", th.RAMCritPct, th.DiskCritPct)
		}
	})
}
