package analysis

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/platform"
)

func loadPolicyText(t *testing.T, s string) (*PolicyFile, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return LoadPolicy(p)
}

func TestLoadPolicy_RejectsWhatWouldBeSilentlyIgnored(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, text, want string }{
		{"typo key", "ram_warn_pc: 70\n", "ram_warn_pc"},
		{"wrong case", "Deny:\n  - WARN\n", "Deny"},
		{"scalar deny", "deny: WARN\n", ""},
		{"warn above crit", "ram_warn_pct: 95\nram_crit_pct: 60\n", "ram_warn_pct"},
		{"warn above default crit", "ram_warn_pct: 99\n", "ram_warn_pct"},
		{"crit below default warn", "disk_crit_pct: 50\n", "disk_crit_pct"},
		{"negative count", "zombie_warn_count: -5\n", "zombie_warn_count"},
		{"negative d-state", "hung_d_state_crit: -1\n", "hung_d_state_crit"},
		{"explicit zero", "ram_crit_pct: 0\n", "ram_crit_pct"},
		{"explicit zero count", "zombie_warn_count: 0\n", "zombie_warn_count"},
		{"empty file", "", "empty"},
		{"comments only", "# nothing\n", "empty"},
		{"empty mapping", "{}\n", "no key"},
		{"list at top", "- a\n", "mapping"},
		{"second document", "ram_crit_pct: 50\n---\nram_crit_pct: 99\n", "more than one"},
		{"empty deny", "deny: []\n", "deny"},
	} {
		if _, err := loadPolicyText(t, tc.text); err == nil {
			t.Errorf("%s: accepted %q", tc.name, tc.text)
		} else if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not mention %q", tc.name, err, tc.want)
		}
	}
}

// Does not fire: ordinary policies, including equal warn and crit and a key
// holding only one side whose default fits.
func TestLoadPolicy_AcceptsValidPolicies(t *testing.T) {
	t.Parallel()
	for _, text := range []string{
		"ram_warn_pct: 70\nram_crit_pct: 90\ndisk_warn_pct: 75\ndeny:\n  - WARN\n",
		"ram_warn_pct: 80\nram_crit_pct: 80\n",
		"ram_crit_pct: 99\n",
		"disk_warn_pct: 60\n",
		"deny: [crit, \" warn \"]\n",
		"zombie_warn_count: 3\n",
		"# keep it short\nram_warn_pct: 70 # percent\n",
		"---\nram_warn_pct: 70\n",
	} {
		if _, err := loadPolicyText(t, text); err != nil {
			t.Errorf("rejected %q: %v", text, err)
		}
	}
}

func TestCheckPolicyAgainst_IOAwaitUsesHostDefaults(t *testing.T) {
	t.Parallel()
	def := DefaultThresholds(platform.EnvBareMetal)
	// A file that sets only the warn side is fine to load: the other side is the host default.
	p, err := loadPolicyText(t, "io_await_warn_ms: 100000\n")
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	if err := CheckPolicyAgainst(def, p); err == nil || !strings.Contains(err.Error(), "io_await_warn_ms") {
		t.Fatalf("warn above the host's crit default must be rejected at run time, got %v", err)
	}
	both, err := loadPolicyText(t, "io_await_warn_ms: 500\nio_await_crit_ms: 100\n")
	if err == nil {
		t.Fatalf("warn above crit, both set, accepted: %+v", both)
	}
	ok, err := loadPolicyText(t, "io_await_warn_ms: 60\nio_await_crit_ms: 200\n")
	if err != nil || CheckPolicyAgainst(def, ok) != nil {
		t.Fatalf("a valid pair rejected: %v / %v", err, CheckPolicyAgainst(def, ok))
	}
	if CheckPolicyAgainst(def, nil) != nil {
		t.Fatal("a nil policy must pass")
	}
}
