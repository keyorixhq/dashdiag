package cmd

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/dashdiag/internal/baseline"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

// A report that cannot be encoded must say so on stderr and exit 3; it must not
// leave an empty stdout behind a normal exit code. The results here carry a NaN
// directly (as if it had not been stopped at the runner) to force the render error.
func TestHealthJSONRenderErrorExitsThree(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	results := []runner.Result{{Name: "IPMI", Data: &models.IPMIInfo{Available: true, Sensors: []models.IPMISensor{{Name: "x", Value: math.NaN()}}}}}
	insights := []models.Insight{{Level: "OK", Check: "IPMI"}}
	snap := &baseline.Snapshot{Hostname: "h", Timestamp: time.Now()}
	c := &cobra.Command{}
	for _, f := range []string{"layered", "diff", "explain", "fix"} {
		c.Flags().Bool(f, false, "")
	}

	var exitCode int
	stdout, stderr := captureStdoutErr(t, func() {
		exitCode, _ = printHealthResults(c, platform.ContainerContext{}, output.ModeJSON, results, insights, snap, time.Second, false)
	})
	if exitCode != 3 {
		t.Errorf("exit code = %d, want 3", exitCode)
	}
	if strings.TrimSpace(stdout) != "" && !json.Valid([]byte(stdout)) {
		t.Errorf("stdout must be empty or a valid document, got %q", stdout)
	}
	if !strings.Contains(stderr, "could not write the report") || !strings.Contains(stderr, "NaN") {
		t.Errorf("stderr must name the failure, got %q", stderr)
	}
}

func TestPrintHealthMainOutputReturnsRenderError(t *testing.T) {
	results := []runner.Result{{Name: "IPMI", Data: &models.IPMIInfo{Available: true, Sensors: []models.IPMISensor{{Name: "x", Value: math.Inf(1)}}}}}
	var err error
	out := captureStdout(t, func() {
		err = printHealthMainOutput(nil, output.ModeJSON, results, nil, nil, healthRenderOpts{})
	})
	if err == nil || out != "" {
		t.Fatalf("got err=%v stdout=%q, want an error and no output", err, out)
	}
}

func TestEncodeOrFailExitsThree(t *testing.T) {
	var err error
	out := captureStdout(t, func() {
		err = encodeOrFail(json.NewEncoder(os.Stdout), map[string]float64{"v": math.NaN()})
	})
	if err == nil || out != "" {
		t.Fatalf("got err=%v stdout=%q", err, out)
	}
	if got := exitCodeForExecuteError(err); got != 3 {
		t.Errorf("exit code = %d, want 3", got)
	}
	var fatal *fatalPreflightError
	if !errors.As(err, &fatal) {
		t.Errorf("want a fatalPreflightError, got %T", err)
	}
	// does not fire: a normal document is written as before.
	out = captureStdout(t, func() {
		err = encodeOrFail(json.NewEncoder(os.Stdout), map[string]float64{"v": 1})
	})
	if err != nil || strings.TrimSpace(out) != `{"v":1}` {
		t.Errorf("got err=%v out=%q", err, out)
	}
}
