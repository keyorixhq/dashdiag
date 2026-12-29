package analysis

import (
	"context"
	"fmt"
	"io/fs"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/runner"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// plantedSource fails the one input the planted collector reads with err.
type plantedSource struct {
	source.Source
	err error
}

func (p plantedSource) ReadFile(path string) ([]byte, error) {
	if p.err != nil {
		return nil, p.err
	}
	return []byte("ok\n"), nil
}

// plantedCollector swallows its read error the way the HugePages collector
// did (an `if err == nil` branch and nothing else) and is registered on no
// list: the mechanism alone must keep its check from reading OK.
type plantedCollector struct{ src source.Source }

func (plantedCollector) Name() string           { return "Planted" }
func (plantedCollector) Timeout() time.Duration { return time.Second }
func (c plantedCollector) Collect(context.Context) (any, error) {
	if b, err := c.src.ReadFile("/sys/planted/state"); err == nil {
		_ = b
	}
	return nil, nil
}

func runPlanted(t *testing.T, err error) []models.Insight {
	t.Helper()
	src := source.Watch{Inner: plantedSource{err: err}}
	var results []runner.Result
	for r := range runner.RunAll(context.Background(), []runner.Collector{plantedCollector{src}}) {
		results = append(results, r)
	}
	return ApplyThresholds(results, DefaultThresholds(platform.EnvBareMetal), platform.EnvBareMetal, platform.ContainerContext{})
}

func TestPlantedSwallowingCollectorIsNotVerified(t *testing.T) {
	prev := isRoot
	isRoot = func() bool { return true }
	t.Cleanup(func() { isRoot = prev })
	for name, tc := range map[string]struct {
		err    error
		reason string // "" = no note: the check may read OK
	}{
		"read ok":    {nil, ""},
		"absent":     {&fs.PathError{Op: "open", Path: "/sys/planted/state", Err: fs.ErrNotExist}, ""},
		"permission": {&fs.PathError{Op: "open", Path: "/sys/planted/state", Err: fs.ErrPermission}, models.ReasonUnreadable},
		"io error":   {&fs.PathError{Op: "read", Path: "/sys/planted/state", Err: syscall.EIO}, models.ReasonUnreadable},
		"timeout":    {fmt.Errorf("read: %w", context.DeadlineExceeded), models.ReasonTimeout},
		"replay gap": {fmt.Errorf("%w: ReadFile /sys/planted/state", source.ErrNotRecorded), models.ReasonNotRecorded},
	} {
		t.Run(name, func(t *testing.T) {
			got := runPlanted(t, tc.err)
			if tc.reason == "" {
				if len(got) != 0 {
					t.Fatalf("want no insight, got %+v", got)
				}
				return
			}
			if len(got) != 1 || !got[0].Unverified || got[0].UnverifiedReason != tc.reason {
				t.Fatalf("want one Unverified %s insight, got %+v", tc.reason, got)
			}
			if !strings.Contains(got[0].Message, "/sys/planted/state") || !strings.Contains(got[0].Message, "not verified") {
				t.Errorf("the note must say not verified and name the input: %q", got[0].Message)
			}
		})
	}
}

func TestFailedInputPermissionNeedsRootOnlyWhenNotRoot(t *testing.T) {
	prev := isRoot
	t.Cleanup(func() { isRoot = prev })
	isRoot = func() bool { return false }
	got := runPlanted(t, &fs.PathError{Op: "open", Path: "/sys/planted/state", Err: fs.ErrPermission})
	if len(got) != 1 || got[0].UnverifiedReason != models.ReasonNeedsRoot || !got[0].NeedsRoot {
		t.Fatalf("non-root permission failure: want needs_root, got %+v", got)
	}
}

func TestFailedInputDoesNotStackOnAFinding(t *testing.T) {
	r := runner.Result{Name: "X", Failed: []source.Failure{{Input: "file /x", Class: source.ClassIO}}}
	warn := []models.Insight{{Level: "WARN", Check: "X", Message: "bad"}}
	if got := failedInputInsights(r, warn); len(got) != 1 {
		t.Fatalf("a check with a finding gets no extra note, got %+v", got)
	}
	info := []models.Insight{{Level: "INFO", Check: "X", Message: "fyi"}}
	if got := failedInputInsights(r, info); len(got) != 2 || !got[1].Unverified {
		t.Fatalf("a plain INFO is not a finding, want a note, got %+v", got)
	}
	two := runner.Result{Name: "X", Failed: []source.Failure{{Input: "file /x", Class: source.ClassIO}, {Input: "cmd y", Class: source.ClassExec}}}
	got := failedInputInsights(two, nil)
	if len(got) != 1 || !strings.Contains(got[0].Message, "and 1 more") {
		t.Fatalf("two failed inputs make one note that counts the rest, got %+v", got)
	}
	if h := strings.Join(got[0].Hints, "\n"); !strings.Contains(h, "/x (") || !strings.Contains(h, "y (") {
		t.Errorf("every failed input is named in the hints, got %q", h)
	}
}

func TestToleratedInputIsNotAGap(t *testing.T) {
	prev := toleratedInputs
	t.Cleanup(func() { toleratedInputs = prev })
	toleratedInputs = []toleratedInput{{"X", "file /opt/*", "", "an optional vendor file only"}, {"X", "file /g", source.ClassGap, "only a gap is fine here"}}
	r := runner.Result{Name: "X", Failed: []source.Failure{{Input: "file /opt/a", Class: source.ClassPermission}}}
	if got := failedInputInsights(r, nil); len(got) != 0 {
		t.Fatalf("a tolerated input must not leave the check unverified, got %+v", got)
	}
	r.Name = "Y"
	if got := failedInputInsights(r, nil); len(got) != 1 {
		t.Fatalf("tolerance is per collector, got %+v", got)
	}
	g := runner.Result{Name: "X", Failed: []source.Failure{{Input: "file /g", Class: source.ClassGap}}}
	if got := failedInputInsights(g, nil); len(got) != 0 {
		t.Fatalf("a row with a class tolerates that class, got %+v", got)
	}
	g.Failed[0].Class = source.ClassPermission
	if got := failedInputInsights(g, nil); len(got) != 1 {
		t.Fatalf("a row with a class tolerates no other class, got %+v", got)
	}
}

func TestToleratedInputsHaveReasons(t *testing.T) {
	seen := map[string]bool{}
	for _, ti := range toleratedInputs {
		if len(strings.Fields(ti.Reason)) < 5 {
			t.Errorf("%s %s: reason %q has fewer than five words", ti.Collector, ti.Input, ti.Reason)
		}
		if ti.Input == "*" || ti.Input == "" || ti.Collector == "" {
			t.Errorf("%+v: a row names one collector and one input (no bulk exemption)", ti)
		}
		k := ti.Collector + "\x00" + ti.Input
		if seen[k] {
			t.Errorf("duplicate row %s %s", ti.Collector, ti.Input)
		}
		seen[k] = true
	}
}
