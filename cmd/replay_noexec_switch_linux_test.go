//go:build linux

package cmd

// Test-only host-command switch for the replay fuzz targets (FuzzWholeBundleReplay,
// FuzzWholeBundleReplayVerdictFlip, FuzzReplayDropOneSweep,
// FuzzCaptureReplayMutationRobustness). Some collectors start a host command (for
// example systemctl) during replay instead of reading the bundle; that dominates the
// cost of an execution. This file lets a rig measure and compare the two worlds
// without touching production code:
//
//	DD_FUZZ_NOEXEC=1          platform.ExecHook logs the binary name and refuses the
//	                          call; the call site sees an exec failure.
//	DD_FUZZ_EXEC_RECORD=FILE  platform.ExecHook appends the binary name to FILE (one
//	                          per line) and lets the command run as usual. Combined with
//	                          DD_FUZZ_NOEXEC=1 the names go to FILE and the call is
//	                          still refused (deny mode with a call count).
//
// Only the base name of the binary is ever logged: never arguments, never output.
// With neither variable set nothing is installed and platform.ExecHook stays nil.
// The dsdfuzzexec build (cmd/dsd/fuzzexechook_dsdfuzzexec.go) is a separate binary and
// is not affected.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/source"
)

const (
	fuzzNoExecEnv     = "DD_FUZZ_NOEXEC"
	fuzzExecRecordEnv = "DD_FUZZ_EXEC_RECORD"
)

var errFuzzNoExec = errors.New("dd-fuzz-noexec: host command refused")

// fuzzExecSwitchHook builds the hook: names only go to w; deny decides whether the
// call is refused.
func fuzzExecSwitchHook(deny bool, w io.Writer) func(context.Context, string, []string) error {
	var mu sync.Mutex
	return func(_ context.Context, name string, _ []string) error {
		clean := strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return '?'
			}
			return r
		}, filepath.Base(name))
		mu.Lock()
		_, _ = fmt.Fprintln(w, clean)
		mu.Unlock()
		if deny {
			return errFuzzNoExec
		}
		return nil
	}
}

// fuzzExecSwitchFromEnv returns the hook for the given environment, or nil when
// neither variable is set (strict no-op). The returned closer releases the record file.
func fuzzExecSwitchFromEnv(getenv func(string) string) (func(context.Context, string, []string) error, func(), error) {
	deny := getenv(fuzzNoExecEnv) == "1"
	path := getenv(fuzzExecRecordEnv)
	if !deny && path == "" {
		return nil, func() {}, nil
	}
	if path == "" {
		return fuzzExecSwitchHook(true, os.Stderr), func() {}, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) //nolint:gosec // G304: rig-controlled scratch path, test binary only
	if err != nil {
		return nil, func() {}, fmt.Errorf("%s: cannot open record file: %w", fuzzExecRecordEnv, err)
	}
	return fuzzExecSwitchHook(deny, f), func() { _ = f.Close() }, nil
}

func init() {
	hook, _, err := fuzzExecSwitchFromEnv(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dd-fuzz-noexec:", err)
		os.Exit(2)
	}
	if hook != nil {
		platform.ExecHook = hook
	}
}

func TestFuzzExecSwitchNoEnvIsNoop(t *testing.T) {
	hook, _, err := fuzzExecSwitchFromEnv(func(string) string { return "" })
	if err != nil || hook != nil {
		t.Fatalf("no env: hook=%v err=%v, want nil hook and nil error", hook != nil, err)
	}
	// DD_FUZZ_NOEXEC=0 is not the switch either.
	hook, _, err = fuzzExecSwitchFromEnv(func(k string) string {
		if k == fuzzNoExecEnv {
			return "0"
		}
		return ""
	})
	if err != nil || hook != nil {
		t.Fatalf("NOEXEC=0: hook=%v err=%v, want nil hook and nil error", hook != nil, err)
	}
	if os.Getenv(fuzzNoExecEnv) != "" || os.Getenv(fuzzExecRecordEnv) != "" {
		t.Skip("switch env is set for this run: the process-level check below does not apply")
	}
	if platform.ExecHook != nil {
		t.Fatal("platform.ExecHook is non-nil in a test binary started without the switch env")
	}
}

func TestFuzzExecSwitchDenyRefusesAndLogsNameOnly(t *testing.T) {
	var sb strings.Builder
	hook := fuzzExecSwitchHook(true, &sb)
	err := hook(context.Background(), "/usr/bin/systemctl", []string{"is-active", "--", "secret-unit"})
	if err == nil {
		t.Fatal("deny mode returned nil, want an error for the call site")
	}
	got := sb.String()
	if got != "systemctl\n" {
		t.Fatalf("logged %q, want only the binary name", got)
	}
	if strings.Contains(got, "secret-unit") || strings.Contains(err.Error(), "secret-unit") {
		t.Fatal("arguments leaked into the log or the error")
	}
}

func TestFuzzExecSwitchRecordWritesNamesOnlyAndAllows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "names.txt")
	env := map[string]string{fuzzExecRecordEnv: path}
	hook, closeFn, err := fuzzExecSwitchFromEnv(func(k string) string { return env[k] })
	if err != nil || hook == nil {
		t.Fatalf("record mode: hook=%v err=%v", hook != nil, err)
	}
	if err := hook(context.Background(), "/usr/bin/dnf", []string{"advisory", "secret-arg"}); err != nil {
		t.Fatalf("record mode refused a call: %v", err)
	}
	if err := hook(context.Background(), "systemctl\nforged", nil); err != nil {
		t.Fatalf("record mode refused a call: %v", err)
	}
	closeFn()
	b, rerr := os.ReadFile(path) //nolint:gosec // G304: t.TempDir path
	if rerr != nil {
		t.Fatal(rerr)
	}
	if got, want := string(b), "dnf\nsystemctl?forged\n"; got != want {
		t.Fatalf("record file = %q, want %q", got, want)
	}
	if strings.Contains(string(b), "secret-arg") {
		t.Fatal("arguments leaked into the record file")
	}
}

func TestFuzzExecSwitchDenyWithRecordFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "names.txt")
	env := map[string]string{fuzzNoExecEnv: "1", fuzzExecRecordEnv: path}
	hook, closeFn, err := fuzzExecSwitchFromEnv(func(k string) string { return env[k] })
	if err != nil || hook == nil {
		t.Fatalf("deny+record: hook=%v err=%v", hook != nil, err)
	}
	if hook(context.Background(), "/bin/systemctl", nil) == nil {
		t.Fatal("deny+record mode did not refuse")
	}
	closeFn()
	b, _ := os.ReadFile(path) //nolint:gosec // G304: t.TempDir path
	if string(b) != "systemctl\n" {
		t.Fatalf("record file = %q, want the name", string(b))
	}
}

// TestFuzzExecSwitchVerdictDigest prints a digest of the verdict map (check name ->
// status, nothing else) of three baseline bundles, so a rig can compare what the
// oracles see in record mode and in deny mode. It does nothing unless
// DD_FUZZ_VERDICT_DIGEST=1.
func TestFuzzExecSwitchVerdictDigest(t *testing.T) {
	if os.Getenv("DD_FUZZ_VERDICT_DIGEST") != "1" {
		t.Skip("DD_FUZZ_VERDICT_DIGEST is not 1")
	}
	fixture, err := loadBundle(dd2MutationFixture())
	if err != nil {
		t.Fatalf("loading fixture: %v", err)
	}
	bundles := []struct {
		name string
		b    *source.Bundle
	}{
		{"capture-fixture", fixture},
		{"verdictflip-baseline", buildBundleFrom(seamDefaults())},
		{"wholebundle-baseline", buildWholeBundle(
			"RHSA-2024:0001 Critical/Sec. openssl-1.1.1w.x86_64\n",
			"MemTotal:       16384000 kB\nMemFree:         8192000 kB\nMemAvailable:   10240000 kB\n",
			"0.10 0.20 0.30 1/234 5678\n")},
	}
	for _, c := range bundles {
		results, insights, _ := replayBundle(c.b, false, true, false, false)
		m := verdictMap(results, insights)
		lines := make([]string, 0, len(m))
		for name, status := range m {
			lines = append(lines, name+"="+status)
		}
		sort.Strings(lines)
		sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
		fmt.Printf("DIGEST %s %s checks=%d\n", c.name, hex.EncodeToString(sum[:]), len(lines))
	}
}

// TestFuzzExecSwitchLiveness is the control for "the seeds started no host command":
// it proves the process-level hook installed by init() really sees a call to the
// hardened exec path. It does nothing unless the switch env is set for the run.
func TestFuzzExecSwitchLiveness(t *testing.T) {
	rec := os.Getenv(fuzzExecRecordEnv)
	deny := os.Getenv(fuzzNoExecEnv) == "1"
	if rec == "" {
		t.Skip("DD_FUZZ_EXEC_RECORD is not set")
	}
	if platform.ExecHook == nil {
		t.Fatal("switch env is set but platform.ExecHook is nil")
	}
	_, err := platform.RunHardened(context.Background(), "true")
	if deny && err == nil {
		t.Fatal("deny mode: the call was not refused")
	}
	if !deny && err != nil {
		t.Fatalf("record mode: the call was refused: %v", err)
	}
	b, rerr := os.ReadFile(rec) //nolint:gosec // G304: rig-controlled scratch path
	if rerr != nil {
		t.Fatal(rerr)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if got := lines[len(lines)-1]; got != "true" {
		t.Fatalf("last recorded name = %q, want %q", got, "true")
	}
}
