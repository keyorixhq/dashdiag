package drilldown

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/collectors"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// TestDispatchKeepsJournalLines is the glued-journal regression: a replayed
// log_tail (the same sanitizeDetails path the live drill-down takes) keeps one
// line per journal line, while an escape sequence, a carriage return, a bidi
// override and a NEL inside a line are still removed. Every other KV value
// stays single-line.
func TestDispatchKeepsJournalLines(t *testing.T) {
	ins := models.Insight{Level: "CRIT", Check: "Systemd", Message: "unit app.service has failed"}
	key := "drilldown\x00" + ins.Check + "\x00" + ins.Message
	evil := &models.Details{
		Type:  "log_tail",
		Title: "Recent journal output for app.service",
		KV: map[string]string{
			"log_tail": "Dec 28 10:00:00 app[1]: one\x1b[2J\r\n" +
				"Dec 28 10:00:01 app[1]: two \u202eKO\u0085forged: OK\n" +
				"Dec 28 10:00:02 app[1]: three\n",
			"result": "exit-code\nforged line",
		},
	}
	blob, err := json.Marshal(evil)
	if err != nil {
		t.Fatal(err)
	}
	rec := source.NewRecorder(source.Live{})
	prev := collectors.SetSource(rec)
	if _, err := rec.Cached(key, func() ([]byte, error) { return blob, nil }); err != nil {
		collectors.SetSource(prev)
		t.Fatal(err)
	}
	collectors.SetSource(prev)
	restore := collectors.SetSource(source.NewReplay(rec.Bundle()))
	defer collectors.SetSource(restore)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got := dispatch(ctx, ins, nil)
	if got == nil {
		t.Fatal("no replayed Details")
	}
	want := "Dec 28 10:00:00 app[1]: one[2J\n" +
		"Dec 28 10:00:01 app[1]: two KOforged: OK\n" +
		"Dec 28 10:00:02 app[1]: three\n"
	if got.KV["log_tail"] != want {
		t.Errorf("log_tail = %q\nwant      %q", got.KV["log_tail"], want)
	}
	if strings.Contains(got.KV["result"], "\n") {
		t.Errorf("result kept a line break: %q", got.KV["result"])
	}
}
