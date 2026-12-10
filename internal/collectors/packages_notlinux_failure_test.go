//go:build !linux

package collectors

import (
	"context"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// DD-COLLECTOR-GAPS-1 Low #22: a failed `brew outdated` must not leave Checked=true
// with 0 updates; it reports query-failed so the analysis layer says "could not
// verify".
func TestPackagesCollector_BrewFailureIsQueryFailed(t *testing.T) {
	b := source.NewBundle()
	b.PutStat("/opt/homebrew/bin/brew", source.FileMeta{Mode: 0o755})
	b.PutCmd("/opt/homebrew/bin/brew", []string{"outdated", "--quiet"}, "", 1)
	prev := SetSource(source.NewReplay(b))
	t.Cleanup(func() { SetSource(prev) })

	raw, err := NewPackagesCollector().Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	info := raw.(*models.PackagesInfo)
	if info.Checked || info.Status != "query-failed" || info.StatusReason == "" {
		t.Fatalf("info = %+v, want Checked=false Status=query-failed with a reason", info)
	}
}

// DD-OFFLINE-HARD-1 (F02): `brew outdated` reaches the network (analytics,
// auto-update) so it must not run at all unless network is allowed. The
// collector reports "not checked (network off)" through the existing
// query-failed channel, so analysis says "could not verify" rather than OK.
func TestPackagesCollector_BrewNotRunWhenNetworkOff(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
	}{
		{"default (no opt-in)", map[string]string{"DSD_OFFLINE": "", "DSD_ALLOW_NETWORK": ""}},
		{"DSD_OFFLINE beats DSD_ALLOW_NETWORK", map[string]string{"DSD_OFFLINE": "1", "DSD_ALLOW_NETWORK": "1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			brewRuns := 0
			prev := SetSource(source.Live{Exec: func(_ context.Context, name string, args ...string) (source.Result, error) {
				if name == "which" {
					return source.Result{Stdout: []byte("/opt/homebrew/bin/brew\n")}, nil
				}
				if strings.HasSuffix(name, "brew") {
					brewRuns++
				}
				return source.Result{}, nil
			}})
			t.Cleanup(func() { SetSource(prev) })
			// The collector probes absolute brew paths on the real filesystem
			// first; fall back to the faked `which` when neither exists.
			raw, err := NewPackagesCollector().Collect(context.Background())
			if err != nil {
				t.Fatalf("Collect: %v", err)
			}
			if brewRuns != 0 {
				t.Fatalf("brew was executed %d time(s) with network off", brewRuns)
			}
			info := raw.(*models.PackagesInfo)
			if info.Checked || info.Status != "query-failed" || info.StatusReason != "not checked (network off)" {
				t.Fatalf("info = %+v, want Checked=false Status=query-failed StatusReason=%q", info, "not checked (network off)")
			}
		})
	}
}

func TestPackagesCollector_BrewRunsWhenNetworkAllowed(t *testing.T) {
	t.Setenv("DSD_OFFLINE", "")
	t.Setenv("DSD_ALLOW_NETWORK", "1")
	brewRuns := 0
	prev := SetSource(source.Live{Exec: func(_ context.Context, name string, args ...string) (source.Result, error) {
		if name == "which" {
			return source.Result{Stdout: []byte("/opt/homebrew/bin/brew\n")}, nil
		}
		if strings.HasSuffix(name, "brew") {
			brewRuns++
		}
		return source.Result{Stdout: []byte("wget\n")}, nil
	}})
	t.Cleanup(func() { SetSource(prev) })
	raw, err := NewPackagesCollector().Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if brewRuns != 1 {
		t.Fatalf("brew executed %d times with network allowed, want 1", brewRuns)
	}
	if info := raw.(*models.PackagesInfo); !info.Checked || info.SecurityUpdates != 1 {
		t.Fatalf("info = %+v, want Checked with 1 outdated package", info)
	}
}
