//go:build linux

package drilldown

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestFailedUnitLogsNoJournalctl guards the "no journald on this host" case:
// when journalctl isn't installed, FailedUnitLogs must return (nil, nil) —
// nothing to report — rather than fabricating a permission-gap note that
// would wrongly suggest running as root would help.
func TestFailedUnitLogsNoJournalctl(t *testing.T) {
	if _, err := exec.LookPath("journalctl"); err == nil {
		t.Skip("journalctl is installed in this environment; this test targets hosts without it")
	}
	d, err := FailedUnitLogs(context.Background(), "sshd.service", 20)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d != nil {
		t.Errorf("expected nil details when journalctl is absent, got %+v", d)
	}
}

// The tests below swap the package-level lookPath/runCmd vars (see
// runcmd_helper_test.go) rather than depending on a real journalctl/host
// state, so they run deterministically regardless of what's installed.
// No t.Parallel() — see swapRunCmd's doc comment.

func TestFailedUnitLogs_EmptyUnitOrDarwin(t *testing.T) {
	if d, err := FailedUnitLogs(context.Background(), "", 20); d != nil || err != nil {
		t.Errorf("empty unit: got (%+v, %v), want (nil, nil)", d, err)
	}
}

// TestFailedUnitLogs_NoJournalctlViaSwap covers the "journalctl absent" branch
// through the swappable lookPath seam (systemd.go must use the package var,
// not a raw exec.LookPath, for this to be deterministic across environments).
func TestFailedUnitLogs_NoJournalctlViaSwap(t *testing.T) {
	swapLookPath(t, func(string) (string, error) { return "", errNotFound })
	swapRunCmd(t, func(_ context.Context, name string, args ...string) (string, error) {
		t.Fatalf("runCmd should not be called when journalctl is absent, got %s %v", name, args)
		return "", nil
	})

	d, err := FailedUnitLogs(context.Background(), "sshd.service", 20)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d != nil {
		t.Errorf("expected nil details when journalctl is absent, got %+v", d)
	}
}

func TestFailedUnitLogs_Success(t *testing.T) {
	swapLookPath(t, func(string) (string, error) { return "/usr/bin/journalctl", nil })
	var calls []string
	swapRunCmd(t, func(_ context.Context, name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		switch name {
		case "journalctl":
			return "Jul 10 00:00:00 sshd[1]: Failed\nJul 10 00:00:01 sshd[2]: Failed\r\nJul 10 00:00:02 sshd[3]: bye \x1b[2J\n", nil
		case "systemctl":
			return "Result=exit-code\nExecMainStatus=255\n", nil
		}
		t.Fatalf("unexpected command: %s %v", name, args)
		return "", nil
	})

	d, err := FailedUnitLogs(context.Background(), "sshd.service", 20)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d == nil {
		t.Fatal("expected non-nil Details for a successful journalctl read")
	}
	if d.Type != "log_tail" || d.KV["log_tail"] == "" {
		t.Errorf("Details = %+v, want a populated log_tail KV entry", d)
	}
	// One journal read and one systemctl show: the extra command stays one.
	if len(calls) != 2 || !strings.HasPrefix(calls[0], "journalctl -u sshd.service -n100 ") ||
		calls[1] != "systemctl show -p Result,ExecMainStatus -- sshd.service" {
		t.Errorf("commands = %q, want one bounded journalctl read and one systemctl show", calls)
	}
	want := "Jul 10 00:00:01 sshd[2]: Failed  (repeated 2 times)\nJul 10 00:00:02 sshd[3]: bye [2J\n"
	if got := d.KV["log_tail"]; got != want {
		t.Errorf("log_tail = %q, want %q (lines kept, repeats counted, CR/ESC gone)", got, want)
	}
	if d.KV["result"] != "exit-code" || d.KV["exit_status"] != "255" {
		t.Errorf("unit state = %q/%q, want exit-code/255", d.KV["result"], d.KV["exit_status"])
	}
}

// TestFailedUnitLogs_NoUnitState: systemctl show failing (or a bundle captured
// before dsd ran it) leaves the log as it was and adds no state keys.
func TestFailedUnitLogs_NoUnitState(t *testing.T) {
	swapLookPath(t, func(string) (string, error) { return "/usr/bin/journalctl", nil })
	swapRunCmd(t, func(_ context.Context, name string, _ ...string) (string, error) {
		if name == "systemctl" {
			return "", errors.New("systemctl: failed")
		}
		return "Jul 10 00:00:00 sshd[1]: one\nJul 10 00:00:01 sshd[1]: two\n", nil
	})
	d, err := FailedUnitLogs(context.Background(), "sshd.service", 20)
	if err != nil || d == nil {
		t.Fatalf("got (%+v, %v)", d, err)
	}
	if _, ok := d.KV["result"]; ok {
		t.Errorf("KV = %q, want no result key when systemctl show failed", d.KV)
	}
	if strings.Count(d.KV["log_tail"], "\n") != 2 {
		t.Errorf("log_tail = %q, want two lines", d.KV["log_tail"])
	}
}

// TestFailedUnitLogs_ReadFailsAsRoot guards the "genuinely logless unit" case:
// a real root run distinguishes nothing from journalctl's stdout-only
// contract, so a failed read as root returns (nil, nil) rather than a
// permission-gap note that would wrongly suggest re-running as root.
func TestFailedUnitLogs_ReadFailsAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root — this guards the root branch specifically")
	}
	swapLookPath(t, func(string) (string, error) { return "/usr/bin/journalctl", nil })
	swapRunCmd(t, func(context.Context, string, ...string) (string, error) {
		return "", errors.New("journalctl: no entries")
	})

	d, err := FailedUnitLogs(context.Background(), "sshd.service", 20)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d != nil {
		t.Errorf("expected nil details on a failed read as root, got %+v", d)
	}
}

// TestFailedUnitLogs_ReadFailsAsNonRoot guards the non-root caveat branch: a
// failed journalctl read must surface an honest "couldn't read the journal"
// note instead of silently implying zero log entries.
func TestFailedUnitLogs_ReadFailsAsNonRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires non-root — this guards the non-root branch specifically")
	}
	swapLookPath(t, func(string) (string, error) { return "/usr/bin/journalctl", nil })
	swapRunCmd(t, func(context.Context, string, ...string) (string, error) {
		return "", errors.New("journalctl: permission denied")
	})

	d, err := FailedUnitLogs(context.Background(), "sshd.service", 20)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d == nil {
		t.Fatal("expected a non-nil caveat Details for a failed non-root read")
	}
	if d.Note == "" {
		t.Error("expected a non-empty Note explaining the read failure")
	}
}
