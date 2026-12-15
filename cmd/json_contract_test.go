package cmd

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/dashdiag/internal/baseline"
	"github.com/keyorixhq/dashdiag/internal/collectors"
)

// README promises `--json` on every diagnostic command. These tests pin the
// early-return paths (nothing to report) that used to print human text, or
// nothing, on stdout in --json mode (DD-CONSISTENCY-1 F19). Each must emit one
// valid JSON document. No t.Parallel(): captureStdout swaps the shared os.Stdout.

func jsonCmd(t *testing.T, flags func(*cobra.Command)) *cobra.Command {
	t.Helper()
	c := &cobra.Command{}
	c.Flags().Bool("json", true, "")
	c.Flags().Bool("plain", false, "")
	if flags != nil {
		flags(c)
	}
	return c
}

func mustJSON(t *testing.T, out string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\n%q", err, out)
	}
	return v
}

func isolatedHome(t *testing.T) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("history store lives outside $HOME for root")
	}
	t.Setenv("HOME", t.TempDir())
}

func TestJSONEmptyPaths_History(t *testing.T) {
	isolatedHome(t)
	c := jsonCmd(t, func(c *cobra.Command) {
		c.Flags().Int("n", 20, "")
		c.Flags().String("host", "testhost", "")
	})
	out := captureStdout(t, func() {
		if err := runHistory(c, nil); err != nil {
			t.Fatalf("runHistory: %v", err)
		}
	})
	if rows, ok := mustJSON(t, out).([]any); !ok || len(rows) != 0 {
		t.Errorf("want an empty JSON array, got %q", out)
	}
}

func TestJSONEmptyPaths_BaselineList(t *testing.T) {
	isolatedHome(t)
	c := jsonCmd(t, nil)
	out := captureStdout(t, func() {
		if err := baselineListCmd.RunE(c, nil); err != nil {
			t.Fatalf("baseline list: %v", err)
		}
	})
	if names, ok := mustJSON(t, out).([]any); !ok || len(names) != 0 {
		t.Errorf("want an empty JSON array, got %q", out)
	}
}

func TestJSONEmptyPaths_TLSNoCerts(t *testing.T) {
	prev := tlsAutoDetectPatternsFn
	tlsAutoDetectPatternsFn = func() []string { return nil }
	t.Cleanup(func() { tlsAutoDetectPatternsFn = prev })
	c := jsonCmd(t, func(c *cobra.Command) {
		c.Flags().Int("warn-days", 30, "")
		c.Flags().Int("crit-days", 7, "")
		c.Flags().Bool("all", false, "")
		c.Flags().StringArray("endpoint", nil, "")
		c.Flags().String("endpoints-file", "", "")
	})
	out := captureStdout(t, func() {
		if err := runTLS(c, nil); err != nil {
			t.Fatalf("runTLS: %v", err)
		}
	})
	if _, ok := mustJSON(t, out).(map[string]any); !ok {
		t.Errorf("want a JSON object, got %q", out)
	}
}

func TestJSONEmptyPaths_PVEOffHost(t *testing.T) {
	if collectors.IsPVEHost() {
		t.Skip("running on a real Proxmox node")
	}
	c := jsonCmd(t, func(c *cobra.Command) { c.Flags().Bool("deep", false, "") })
	out := captureStdout(t, func() {
		if err := runPVE(c, nil); err != nil {
			t.Fatalf("runPVE: %v", err)
		}
	})
	obj, ok := mustJSON(t, out).(map[string]any)
	if !ok || obj["is_pve"] != false {
		t.Errorf("want {\"is_pve\": false, ...}, got %q", out)
	}
}

func TestJSONEmptyPaths_DBNoServers(t *testing.T) {
	if collectors.PostgresAvailable() || collectors.MySQLAvailable() || collectors.RedisAvailable() ||
		collectors.MemcachedAvailable() || collectors.MongoDBAvailable() {
		t.Skip("a database server is running on this host")
	}
	c := jsonCmd(t, nil)
	out := captureStdout(t, func() {
		if err := runDB(c, nil); err != nil {
			t.Fatalf("runDB: %v", err)
		}
	})
	obj, ok := mustJSON(t, out).(map[string]any)
	if !ok {
		t.Fatalf("want a JSON object, got %q", out)
	}
	if _, ok := obj["stopped"].([]any); !ok {
		t.Errorf(`want a "stopped" array (never null), got %q`, out)
	}
}

func TestStoppedDBsJSONNeverNil(t *testing.T) {
	if got := stoppedDBsJSON(nil); got == nil {
		t.Error("nil slice would encode as null")
	}
}

func TestJSONStory_WithHistory(t *testing.T) {
	isolatedHome(t)
	host, _ := os.Hostname()
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for i, status := range []string{"OK", "CRIT"} {
		snap := &baseline.Snapshot{
			Hostname:  host,
			Timestamp: base.Add(time.Duration(i) * time.Hour),
			Checks:    []baseline.CheckResult{{Name: "Disk", Status: status}},
		}
		if err := baseline.SaveBaseline(snap); err != nil {
			t.Fatalf("seed snapshot %d: %v", i, err)
		}
	}
	c := jsonCmd(t, nil)
	out := captureStdout(t, func() {
		if err := runStory(c, nil); err != nil {
			t.Fatalf("runStory: %v", err)
		}
	})
	obj, ok := mustJSON(t, out).(map[string]any)
	if !ok || obj["status"] != "ok" || obj["snapshots"] != float64(2) {
		t.Errorf("want {status: ok, snapshots: 2, story: ...}, got %q", out)
	}
}
