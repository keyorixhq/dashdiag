package cmd

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/dashdiag/internal/demo"
	"github.com/keyorixhq/dashdiag/internal/render"
	"github.com/keyorixhq/dashdiag/internal/testutil/schemacheck"
)

// newBareDemoCmd returns a cobra.Command with the flags runDemo reads, without
// going through rootCmd's PersistentPreRun (which would print the real brand
// header and touch package-level flag state shared with other tests).
func newBareDemoCmd() *cobra.Command {
	c := &cobra.Command{}
	f := c.Flags()
	f.Bool("list", false, "")
	f.Bool("json", false, "")
	f.Bool("plain", false, "")
	return c
}

// No t.Parallel() anywhere in this file — captureStdout/captureStderr swap the
// shared global os.Stdout/os.Stderr (same convention as
// internal/render/health_mock_test.go's quietStdout), and runDemo's exit-code
// tests read/write the shared pendingExitCode package var.
func TestDemoList(t *testing.T) {
	c := newBareDemoCmd()
	if err := c.Flags().Set("list", "true"); err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t, func() {
		if err := runDemo(c, nil); err != nil {
			t.Errorf("runDemo(--list): %v", err)
		}
	})
	for _, name := range demo.Names() {
		if !strings.Contains(out, name) {
			t.Errorf("--list output missing scenario %q:\n%s", name, out)
		}
	}
	if !strings.Contains(out, demo.Default()) {
		t.Errorf("--list output missing default scenario %q:\n%s", demo.Default(), out)
	}
}

func TestDemoDefaultScenario(t *testing.T) {
	c := newBareDemoCmd()
	var stdout, stderr string
	stderr = captureStderr(t, func() {
		stdout = captureStdout(t, func() {
			if err := runDemo(c, nil); err != nil {
				t.Errorf("runDemo(): %v", err)
			}
		})
	})
	if !strings.Contains(stderr, "DEMO") {
		t.Errorf("stderr missing DEMO banner:\n%s", stderr)
	}
	if !strings.Contains(stdout, "Drives") {
		t.Errorf("stdout missing expected failing-drive row:\n%s", stdout)
	}
}

func TestDemoNamedScenario(t *testing.T) {
	c := newBareDemoCmd()
	stdout := captureStdout(t, func() {
		if err := runDemo(c, []string{"docker-host-meltdown"}); err != nil {
			t.Errorf("runDemo(docker-host-meltdown): %v", err)
		}
	})
	if !strings.Contains(stdout, "Docker") {
		t.Errorf("stdout missing expected Docker row for docker-host-meltdown:\n%s", stdout)
	}
}

// TestDemoTopCatchLine covers the Top catch line's presence in `dsd demo`'s
// human output — docker-host-meltdown's only CRIT is Docker (the crash-loop
// finding), so it must win regardless of the WARN-level Hardening/Memory
// findings the same fixture carries.
func TestDemoTopCatchLine(t *testing.T) {
	c := newBareDemoCmd()
	stdout := captureStdout(t, func() {
		if err := runDemo(c, []string{"docker-host-meltdown"}); err != nil {
			t.Errorf("runDemo(docker-host-meltdown): %v", err)
		}
	})
	if !strings.Contains(stdout, "Top catch: container \"payments-api\" is crash looping") {
		t.Errorf("stdout missing Top catch line for docker-host-meltdown:\n%s", stdout)
	}
	if !strings.Contains(stdout, "(docker)") {
		t.Errorf("stdout missing Top catch topic slug:\n%s", stdout)
	}
}

func TestDemoUnknownScenario(t *testing.T) {
	c := newBareDemoCmd()
	err := captureStderrErr(t, func() error {
		return runDemo(c, []string{"does-not-exist"})
	})
	if err == nil {
		t.Fatal("runDemo(does-not-exist) = nil error, want an error")
	}
}

// captureStderrErr runs f with stderr suppressed and returns f's error.
func captureStderrErr(t *testing.T, f func() error) error {
	t.Helper()
	var err error
	captureStderr(t, func() { err = f() })
	return err
}

func TestDemoJSONHasDemoTrueAndHealthSchema(t *testing.T) {
	c := newBareDemoCmd()
	if err := c.Flags().Set("json", "true"); err != nil {
		t.Fatal(err)
	}
	stdout := captureStdout(t, func() {
		if err := runDemo(c, nil); err != nil {
			t.Errorf("runDemo(--json): %v", err)
		}
	})

	var out map[string]any
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("--json output is not valid JSON: %v\n%s", err, stdout)
	}
	if demoVal, ok := out["demo"]; !ok || demoVal != true {
		t.Errorf("json output missing top-level demo:true, got demo=%v", out["demo"])
	}
	for _, field := range []string{"hostname", "os", "verdict", "counts", "checks", "insights"} {
		if _, ok := out[field]; !ok {
			t.Errorf("json output missing dsd health --json contract field %q: %s", field, stdout)
		}
	}
	if out["hostname"] != "db-prod-02" {
		t.Errorf("json hostname = %v, want the failing-drive fixture's simulated host, not this machine's", out["hostname"])
	}
}

// TestDemoAlwaysExitsZero: `dsd demo` renders a scenario carrying a real CRIT
// insight, but must never raise pendingExitCode — it's simulated data, not a
// live host gate a script could mistake for a real result (see this file's
// package doc and contract_test.go's exitCodeContract entry for "demo").
func TestDemoAlwaysExitsZero(t *testing.T) {
	prev := pendingExitCode
	pendingExitCode = 0
	defer func() { pendingExitCode = prev }()

	c := newBareDemoCmd()
	captureStderr(t, func() {
		captureStdout(t, func() {
			// failing-drive carries a CRIT insight (Drives: SMART FAILED).
			if err := runDemo(c, []string{"failing-drive"}); err != nil {
				t.Errorf("runDemo(failing-drive): %v", err)
			}
		})
	})
	if pendingExitCode != 0 {
		t.Errorf("pendingExitCode = %d after a CRIT demo scenario, want 0 — dsd demo must always exit 0", pendingExitCode)
	}
}

// TestDemoJSONValidatesAgainstPublicSchema runs the REAL `dsd demo --json` path
// for every embedded scenario and validates the emitted document against
// schema/dsd-output.json (additionalProperties:false at the root), so the
// top-level "demo" key can never drift away from the public contract again.
// schema/example-output.json is covered by internal/render's example test.
func TestDemoJSONValidatesAgainstPublicSchema(t *testing.T) {
	raw, err := os.ReadFile("../schema/dsd-output.json")
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("schema is not valid JSON: %v", err)
	}
	props, _ := schema["properties"].(map[string]any)
	if _, ok := props["demo"]; !ok {
		t.Fatal("schema/dsd-output.json does not declare the top-level demo property")
	}

	names := demo.Names()
	if len(names) == 0 {
		t.Fatal("no demo scenarios")
	}
	for _, name := range names {
		c := newBareDemoCmd()
		if err := c.Flags().Set("json", "true"); err != nil {
			t.Fatal(err)
		}
		stdout := captureStdout(t, func() {
			if err := runDemo(c, []string{name}); err != nil {
				t.Errorf("runDemo(%s --json): %v", name, err)
			}
		})
		var doc any
		if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
			t.Fatalf("%s: output is not valid JSON: %v", name, err)
		}
		if m, _ := doc.(map[string]any); m["demo"] != true {
			t.Errorf("%s: demo = %v, want true", name, m["demo"])
		}
		for _, e := range schemacheck.Validate(schema, doc, "$") {
			t.Errorf("%s: %s", name, e)
		}
	}
}

// TestHealthJSONOmitsDemoKey: "demo" belongs to `dsd demo --json` only; the
// health document is byte-identical to before (omitempty).
func TestHealthJSONOmitsDemoKey(t *testing.T) {
	out, err := render.RenderJSON(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	if _, present := m["demo"]; present {
		t.Errorf("dsd health --json must not carry a demo key, got %v", m["demo"])
	}
}
