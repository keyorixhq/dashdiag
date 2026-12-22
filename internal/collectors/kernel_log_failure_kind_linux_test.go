//go:build linux

package collectors

import (
	"context"
	"os/exec"
	"testing"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// runResultSource answers every command with a fixed result or error, so a test
// can state how the tool failed (permission text on stderr, absent, timed out).
type runResultSource struct {
	*source.Replay
	res source.Result
	err error
}

func (s runResultSource) Run(context.Context, string, ...string) (source.Result, error) {
	return s.res, s.err
}

func withRunResult(t *testing.T, res source.Result, err error) {
	t.Helper()
	prev := SetSource(runResultSource{Replay: source.NewReplay(source.NewBundle()), res: res, err: err})
	t.Cleanup(func() { SetSource(prev) })
}

var failureKindCases = []struct {
	name string
	res  source.Result
	err  error
	want string
}{
	{"permission text on stderr", source.Result{ExitCode: 1, Stderr: []byte("dmesg: read kernel buffer failed: Operation not permitted\n")}, nil, models.ReasonUnreadable},
	{"permission denied on stderr", source.Result{ExitCode: 1, Stderr: []byte("Permission denied")}, nil, models.ReasonUnreadable},
	{"tool absent", source.Result{}, &exec.Error{Name: "dmesg", Err: exec.ErrNotFound}, models.ReasonCollectorError},
	{"plain failure", source.Result{ExitCode: 2, Stderr: []byte("boom")}, nil, models.ReasonCollectorError},
	{"timeout", source.Result{}, context.DeadlineExceeded, models.ReasonTimeout},
}

func TestOOMCollector_UnreadableKernelLogKind(t *testing.T) {
	for _, tc := range failureKindCases {
		t.Run(tc.name, func(t *testing.T) {
			withRunResult(t, tc.res, tc.err)
			raw, err := NewOOMCollector().Collect(context.Background())
			if err != nil {
				t.Fatalf("Collect: %v", err)
			}
			info := raw.(*models.OOMInfo)
			if info.StatusReason == "" {
				t.Fatal("StatusReason empty, want the unreadable disclosure")
			}
			if info.StatusKind != tc.want {
				t.Errorf("StatusKind = %q, want %q", info.StatusKind, tc.want)
			}
		})
	}
}

func TestCollectSeveritySummary_FailureKind(t *testing.T) {
	for _, tc := range failureKindCases {
		t.Run(tc.name, func(t *testing.T) {
			withRunResult(t, tc.res, tc.err)
			info := &models.LogsInfo{}
			collectSeveritySummary(context.Background(), info, time.Hour)
			if !info.ErrorScanFailed {
				t.Fatal("ErrorScanFailed = false, want true")
			}
			if info.ErrorScanKind != tc.want {
				t.Errorf("ErrorScanKind = %q, want %q", info.ErrorScanKind, tc.want)
			}
		})
	}
}

func TestWorseFailureKind(t *testing.T) {
	if got := worseFailureKind(models.ReasonCollectorError, models.ReasonUnreadable); got != models.ReasonUnreadable {
		t.Errorf("permission must win, got %q", got)
	}
	if got := worseFailureKind(models.ReasonCollectorError, models.ReasonTimeout); got != models.ReasonTimeout {
		t.Errorf("timeout must beat a plain failure, got %q", got)
	}
	if got := worseFailureKind("", ""); got != "" {
		t.Errorf("no failure stays empty, got %q", got)
	}
}
