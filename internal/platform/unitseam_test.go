package platform

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
)

// execProbe records every command that reaches ExecHook and denies it, so no
// process is ever started. Tests using it must not run in parallel: ExecHook and
// UnitActiveSeam are package globals.
type execProbe struct {
	names []string
	args  [][]string
}

func installExecProbe(t *testing.T) *execProbe {
	t.Helper()
	p := &execProbe{}
	prevHook, prevSeam := ExecHook, UnitActiveSeam
	ExecHook = func(_ context.Context, name string, args []string) error {
		p.names = append(p.names, name)
		p.args = append(p.args, args)
		return errors.New("denied by test")
	}
	UnitActiveSeam = nil
	t.Cleanup(func() { ExecHook, UnitActiveSeam = prevHook, prevSeam })
	return p
}

func foundLookup(calls *int) func(string) (string, error) {
	return func(string) (string, error) { *calls++; return "/usr/bin/systemctl", nil }
}

// With no seam installed the probe is exactly the command it always was:
// systemctl is-active -- <unit>, through RunHardened (so ExecHook sees it).
func TestSystemctlIsActive_NoSeamRunsSameCommand(t *testing.T) {
	p := installExecProbe(t)
	lookups := 0
	if systemctlIsActiveWithLookup("sshd.service", foundLookup(&lookups)) {
		t.Fatal("a denied probe must read as not active")
	}
	if lookups != 1 || len(p.names) != 1 {
		t.Fatalf("lookups=%d hookCalls=%d, want 1 and 1", lookups, len(p.names))
	}
	if filepath.Base(p.names[0]) != "systemctl" {
		t.Errorf("command = %q, want systemctl", p.names[0])
	}
	if want := []string{"is-active", "--", "sshd.service"}; !reflect.DeepEqual(p.args[0], want) {
		t.Errorf("args = %v, want %v", p.args[0], want)
	}
}

// A seam that serves the probe replaces the exec entirely: no lookup, no hook.
func TestSystemctlIsActive_ServedSeamNeverExecs(t *testing.T) {
	p := installExecProbe(t)
	var gotUnit string
	UnitActiveSeam = func(_ context.Context, unit string) (bool, bool) { gotUnit = unit; return true, true }
	lookups := 0
	if !systemctlIsActiveWithLookup("sshd.service", foundLookup(&lookups)) {
		t.Fatal("served answer (active) was not returned")
	}
	if gotUnit != "sshd.service" || lookups != 0 || len(p.names) != 0 {
		t.Fatalf("unit=%q lookups=%d hookCalls=%d, want sshd.service 0 0", gotUnit, lookups, len(p.names))
	}
}

// A seam that declines (served=false) leaves the probe to run unchanged.
func TestSystemctlIsActive_DecliningSeamRunsSameCommand(t *testing.T) {
	p := installExecProbe(t)
	UnitActiveSeam = func(context.Context, string) (bool, bool) { return true, false }
	lookups := 0
	if systemctlIsActiveWithLookup("sshd.service", foundLookup(&lookups)) {
		t.Fatal("declined seam's active value must be ignored")
	}
	if len(p.names) != 1 || !reflect.DeepEqual(p.args[0], []string{"is-active", "--", "sshd.service"}) {
		t.Fatalf("hook calls = %v %v, want the unchanged systemctl probe", p.names, p.args)
	}
}

// A name that is not a plausible unit is never handed to the seam either.
func TestSystemctlIsActive_InvalidUnitSkipsSeam(t *testing.T) {
	p := installExecProbe(t)
	called := false
	UnitActiveSeam = func(context.Context, string) (bool, bool) { called = true; return true, true }
	lookups := 0
	if systemctlIsActiveWithLookup("--now", foundLookup(&lookups)) {
		t.Fatal("option-shaped name must read as not active")
	}
	if called || len(p.names) != 0 {
		t.Fatalf("seamCalled=%v hookCalls=%d, want false 0", called, len(p.names))
	}
}
