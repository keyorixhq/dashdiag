package render

import (
	"encoding/json"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

func checkStatuses(t *testing.T, results []runner.Result, insights []models.Insight) map[string]string {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	data, err := RenderJSON(results, insights)
	if err != nil {
		t.Fatal(err)
	}
	var out JSONOutput
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, c := range out.Checks {
		got[c.Name] = c.Status
	}
	return got
}

// An insight belongs to one collector: the exact name, else the longest name
// that qualifies it. "DNS resolver" is a collector of its own next to "DNS", so
// its insights (an errored run discloses itself under the collector name) must
// not change the status of "DNS".
func TestRenderJSON_CheckStatusOwnerIsLongestName(t *testing.T) {
	ok := &models.CPUInfo{}
	cases := []struct {
		name     string
		results  []runner.Result
		insights []models.Insight
		want     map[string]string
	}{
		{"errored sibling named by a longer name",
			[]runner.Result{{Name: "DNS", Data: ok}, {Name: "DNS resolver", Err: errTest("boom")}},
			[]models.Insight{{Level: "INFO", Check: "DNS resolver", Message: "check could not run", Unverified: true}},
			map[string]string{"DNS": "OK", "DNS resolver": "ERROR"}},
		{"sibling's subsystem insight",
			[]runner.Result{{Name: "DNS", Data: ok}, {Name: "DNS resolver", Data: ok}},
			[]models.Insight{{Level: "WARN", Check: "DNS resolver/stub", Message: "a"}},
			map[string]string{"DNS": "OK", "DNS resolver": "WARN"}},
		{"space-continued subsystem still reaches the shorter collector",
			[]runner.Result{{Name: "DNS", Data: ok}, {Name: "DNS resolver", Data: ok}},
			[]models.Insight{{Level: "WARN", Check: "DNS /etc/resolv.conf", Message: "a"}},
			map[string]string{"DNS": "WARN", "DNS resolver": "OK"}},
		{"exact name still counts for the shorter collector",
			[]runner.Result{{Name: "DNS", Data: ok}, {Name: "DNS resolver", Data: ok}},
			[]models.Insight{{Level: "CRIT", Check: "DNS", Message: "a"}},
			map[string]string{"DNS": "CRIT", "DNS resolver": "OK"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := checkStatuses(t, tc.results, tc.insights)
			for n, want := range tc.want {
				if got[n] != want {
					t.Errorf("checks[%s].status = %q, want %q", n, got[n], want)
				}
			}
		})
	}
}

type errTest string

func (e errTest) Error() string { return string(e) }
