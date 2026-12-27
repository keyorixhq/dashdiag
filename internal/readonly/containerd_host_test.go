//go:build linux

package readonly

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/collectors"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// socketUp is the live source with two things synthesised: the containerd socket dial answers
// "reachable", and ctr/containerd-ctr answer the three read verbs the collector uses from
// canned output (anything else exits 9). Each ctr call is first reported to platform.ExecHook,
// exactly where a real exec is, so the harness recorder sees what the collector asked for.
// Every other input is the live source.
type socketUp struct{ source.Source }

func (s *socketUp) Run(ctx context.Context, name string, args ...string) (source.Result, error) {
	if b := filepath.Base(name); b != "ctr" && b != "containerd-ctr" {
		return s.Source.Run(ctx, name, args...)
	}
	if platform.ExecHook != nil {
		// The harness hook records and denies; the denial is ignored on purpose, the answer
		// below is canned and no process is ever started.
		_ = platform.ExecHook(ctx, name, args)
	}
	switch joined := strings.Join(args, " "); {
	case joined == "version":
		return source.Result{Stdout: []byte("Client:\n  Version: v1.7.0\n")}, nil
	case joined == "namespaces list -q":
		return source.Result{Stdout: []byte("k8s.io\ndefault\n")}, nil
	case len(args) == 5 && args[0] == "-n" && args[2] == "containers" && args[3] == "list" && args[4] == "-q":
		return source.Result{Stdout: []byte("abc\n")}, nil
	}
	return source.Result{ExitCode: 9}, nil
}

func (s *socketUp) Cached(key string, produce func() ([]byte, error)) ([]byte, error) {
	if strings.HasPrefix(key, "dial/unix//") && strings.HasSuffix(key, "containerd/containerd.sock") {
		return []byte{'1'}, nil
	}
	return s.Source.Cached(key, produce)
}

func runSyntheticContainerdHost(t *testing.T) []execTrace {
	t.Helper()
	runMu.Lock()
	defer runMu.Unlock()
	w := &socketUp{}
	prev := collectors.SetSource(w)
	w.Source = prev
	t.Cleanup(func() { collectors.SetSource(prev) })
	recorder.reset()
	if _, err := collectors.NewContainerdCollector().Collect(context.Background()); err != nil {
		t.Fatalf("collect: %v", err)
	}
	return recorder.snapshot()
}

// TestContainerdHostExecsAllowlisted: on a host with a containerd socket the collector runs
// ctr (version, namespaces list, containers list). They must be seen, and the read-only oracle
// must accept every one. Red proof: with the ctr rows missing the same trace is rejected.
func TestContainerdHostExecsAllowlisted(t *testing.T) {
	execs := runSyntheticContainerdHost(t)
	seen := map[string]bool{}
	for _, e := range execs {
		if b := filepath.Base(e.Name); b == "ctr" || b == "containerd-ctr" {
			seen[strings.Join(e.Args, " ")] = true
		}
	}
	for _, want := range []string{"version", "namespaces list -q", "-n k8s.io containers list -q"} {
		if !seen[want] {
			t.Fatalf("synthetic containerd host never ran `ctr %s` (saw %v): the host is not exercising the collector", want, seen)
		}
	}
	if v := execOracleViolation(execs); v != "" {
		t.Fatalf("green: %s", v)
	}
	saved := map[string]toolRule{}
	for _, k := range []string{"ctr", "containerd-ctr"} {
		saved[k] = execAllowlistContract[k]
		delete(execAllowlistContract, k)
	}
	defer func() {
		for k, r := range saved {
			execAllowlistContract[k] = r
		}
	}()
	if v := execOracleViolation(execs); !strings.Contains(v, "ctr") {
		t.Fatalf("red: without the ctr rows the oracle must reject the containerd host's execs, got %q", v)
	}
}
