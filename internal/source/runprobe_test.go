package source

import (
	"context"
	"errors"
	"testing"
)

func TestRunProbe_ReplayServesRecordedCommand(t *testing.T) {
	b := NewBundle()
	b.PutCmd("systemctl", []string{"is-active", "--", "a.service"}, "active\n", 0)
	b.PutCmd("systemctl", []string{"is-active", "--", "b.service"}, "inactive\n", 3)
	rp := NewReplay(b)

	res, err := RunProbe(context.Background(), rp, "systemctl", "is-active", "--", "a.service")
	if err != nil || res.ExitCode != 0 || string(res.Stdout) != "active\n" {
		t.Fatalf("recorded probe: res=%+v err=%v", res, err)
	}
	res, err = RunProbe(context.Background(), rp, "systemctl", "is-active", "--", "b.service")
	if err != nil || res.ExitCode != 3 {
		t.Fatalf("recorded non-zero probe: res=%+v err=%v", res, err)
	}
	if rp.Gaps() != 0 {
		t.Errorf("gaps = %d after served probes, want 0", rp.Gaps())
	}
}

// An unrecorded probe fails with the same error class as an unrecorded Run, and
// differs only in not being counted as a recording gap.
func TestRunProbe_ReplayUnrecordedFailsClosedWithoutGap(t *testing.T) {
	rp := NewReplay(NewBundle())

	_, probeErr := RunProbe(context.Background(), rp, "systemctl", "is-active", "--", "x.service")
	if !errors.Is(probeErr, ErrNotRecorded) {
		t.Fatalf("probe error = %v, want ErrNotRecorded", probeErr)
	}
	if rp.Gaps() != 0 {
		t.Fatalf("gaps = %d after an unrecorded probe, want 0", rp.Gaps())
	}

	_, runErr := rp.Run(context.Background(), "systemctl", "is-active", "--", "x.service")
	if !errors.Is(runErr, ErrNotRecorded) {
		t.Fatalf("run error = %v, want ErrNotRecorded", runErr)
	}
	if probeErr.Error() != runErr.Error() {
		t.Errorf("probe error %q differs from run error %q", probeErr, runErr)
	}
	if rp.Gaps() != 1 {
		t.Errorf("gaps = %d after an unrecorded Run, want 1 (Run still counts)", rp.Gaps())
	}
}

type recordingSource struct {
	Source
	runs [][]string
}

func (r *recordingSource) Run(_ context.Context, name string, args ...string) (Result, error) {
	r.runs = append(r.runs, append([]string{name}, args...))
	return Result{Stdout: []byte("ok")}, nil
}

// On any source other than a Replay, RunProbe is exactly src.Run.
func TestRunProbe_NonReplayDelegatesToRun(t *testing.T) {
	src := &recordingSource{}
	res, err := RunProbe(context.Background(), src, "systemctl", "is-active", "--", "a.service")
	if err != nil || string(res.Stdout) != "ok" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if len(src.runs) != 1 || len(src.runs[0]) != 4 || src.runs[0][0] != "systemctl" || src.runs[0][3] != "a.service" {
		t.Fatalf("delegated runs = %v", src.runs)
	}
}
