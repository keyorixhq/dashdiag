package collectors

import (
	"context"
	"errors"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/source"
)

func TestUnitActiveSeamIsInstalled(t *testing.T) {
	if platform.UnitActiveSeam == nil {
		t.Fatal("collectors must install platform.UnitActiveSeam")
	}
}

// Off replay (live, capture) the seam declines, so platform runs the probe
// itself exactly as before and the source's runner is never consulted.
func TestUnitActiveViaReplay_LiveSourceDeclines(t *testing.T) {
	runs := 0
	prev := SetSource(source.Live{Exec: func(context.Context, string, ...string) (source.Result, error) {
		runs++
		return source.Result{}, nil
	}})
	defer SetSource(prev)

	if active, served := unitActiveViaReplay(context.Background(), "sshd.service"); served || active {
		t.Fatalf("live source: active=%v served=%v, want false false", active, served)
	}
	if runs != 0 {
		t.Fatalf("live source runner called %d times, want 0", runs)
	}
}

// Under replay the recorded answer is served and no host command is started.
func TestUnitActiveViaReplay_ServesRecordedAnswerWithoutExec(t *testing.T) {
	hookCalls := 0
	prevHook := platform.ExecHook
	platform.ExecHook = func(context.Context, string, []string) error { hookCalls++; return errors.New("denied") }
	defer func() { platform.ExecHook = prevHook }()

	b := source.NewBundle()
	b.PutCmd("systemctl", []string{"is-active", "--", "up.service"}, "active\n", 0)
	b.PutCmd("systemctl", []string{"is-active", "--", "down.service"}, "inactive\n", 3)
	prev := SetSource(source.NewReplay(b))
	defer SetSource(prev)

	if active, served := unitActiveViaReplay(context.Background(), "up.service"); !served || !active {
		t.Errorf("up.service: active=%v served=%v, want true true", active, served)
	}
	if active, served := unitActiveViaReplay(context.Background(), "down.service"); !served || active {
		t.Errorf("down.service: active=%v served=%v, want false true", active, served)
	}
	if hookCalls != 0 {
		t.Fatalf("ExecHook saw %d calls during replay, want 0", hookCalls)
	}
}

// An unrecorded probe fails closed (not active, still "served" so platform does
// not run it), with the same ErrNotRecorded class as any unrecorded command, and
// without marking the calling collector as having hit a recording gap.
func TestUnitActiveViaReplay_UnrecordedFailsClosed(t *testing.T) {
	hookCalls := 0
	prevHook := platform.ExecHook
	platform.ExecHook = func(context.Context, string, []string) error { hookCalls++; return errors.New("denied") }
	defer func() { platform.ExecHook = prevHook }()

	rp := source.NewReplay(source.NewBundle())
	prev := SetSource(rp)
	defer SetSource(prev)

	if active, served := unitActiveViaReplay(context.Background(), "x.service"); !served || active {
		t.Fatalf("unrecorded: active=%v served=%v, want false true", active, served)
	}
	if hookCalls != 0 {
		t.Fatalf("ExecHook saw %d calls during replay, want 0", hookCalls)
	}
	if rp.Gaps() != 0 {
		t.Errorf("gaps = %d, want 0: platform detection is not a collector input", rp.Gaps())
	}
	if _, err := runCmd(context.Background(), "systemctl", "is-active", "--", "x.service"); !errors.Is(err, source.ErrNotRecorded) {
		t.Errorf("an ordinary unrecorded command returns %v, want ErrNotRecorded (same class)", err)
	}
}
