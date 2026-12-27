package cmd

// compare_decode_input_test.go: `dsd compare` and `dsd decode` must reject a
// JSON document that is not a dsd report, show the worst status of a check
// name listed twice, and never shorten a host list after a broken stream.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/share"
)

func TestReadCompareStream_RejectsNonReports(t *testing.T) {
	t.Parallel()
	for _, doc := range []string{
		`{}`,
		`null`,
		`{"error":"denied"}`,
		`[]`,
		`"text"`,
		`42`,
		`{"hostname":"web1"}`,
		`{"hostname":"web1","checks":null}`,
		`{"hostname":"web1","checks":{}}`,
	} {
		snaps, err := readCompareStream(strings.NewReader(doc))
		if err == nil {
			t.Errorf("%s accepted as a snapshot (%d snapshots), want an error", doc, len(snaps))
		}
	}
}

func TestReadCompareStream_RejectsNonReportAmongReports(t *testing.T) {
	t.Parallel()
	in := compareSnapA + "\n" + `{"error":"denied"}` + "\n" + compareSnapB
	_, err := readCompareStream(strings.NewReader(in))
	if err == nil || !strings.Contains(err.Error(), "document 2") {
		t.Fatalf("want an error naming document 2, got %v", err)
	}
}

func TestLoadCompareSnapshots_ErrorNamesFile(t *testing.T) {
	t.Parallel()
	good := filepath.Join(t.TempDir(), "good.json")
	bad := filepath.Join(t.TempDir(), "denied.json")
	if err := os.WriteFile(good, []byte(compareSnapA), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte(`{"error":"denied"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := loadCompareSnapshots([]string{good, bad})
	if err == nil || !strings.Contains(err.Error(), bad) {
		t.Fatalf("want an error that names %s, got %v", bad, err)
	}
}

// Does not fire: older reports lack newer keys, and a clean host has empty lists.
func TestReadCompareStream_AcceptsOldAndCleanReports(t *testing.T) {
	t.Parallel()
	for _, doc := range []string{
		`{"hostname":"web1","checks":[{"name":"Disk","status":"OK"}]}`,
		`{"hostname":"web1","checks":[],"insights":[]}`,
		`{"hostname":"web1","timestamp":"2026-01-01T00:00:00Z","version":"1.0.0","checks":[{"name":"Disk","status":"OK"}],"insights":null}`,
		compareSnapA,
	} {
		snaps, err := readCompareStream(strings.NewReader(doc))
		if err != nil || len(snaps) != 1 {
			t.Errorf("%s: got %d snapshots, err %v; want 1, nil", doc, len(snaps), err)
		}
	}
}

func TestReadCompareStream_StrayBracketIsAnError(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		compareSnapA + "}\n" + compareSnapB,
		compareSnapA + "]\n" + compareSnapB,
		compareSnapA + "\n[" + compareSnapB + "]",
		"[" + compareSnapA + "," + compareSnapB + "]",
		compareSnapA + "\n" + compareSnapB + "\n]",
	} {
		snaps, err := readCompareStream(strings.NewReader(in))
		if err == nil {
			t.Errorf("%.30q... accepted with %d snapshots, want an error (a failed read must not shorten the host list)", in, len(snaps))
		}
	}
}

// Does not fire: a stream of objects separated by newlines, spaces or nothing.
func TestReadCompareStream_ConcatenatedObjects(t *testing.T) {
	t.Parallel()
	for _, sep := range []string{"\n", "\r\n", " ", "", "\n\n\n"} {
		snaps, err := readCompareStream(strings.NewReader(compareSnapA + sep + compareSnapB + "\n"))
		if err != nil || len(snaps) != 2 {
			t.Errorf("separator %q: got %d snapshots, err %v; want 2, nil", sep, len(snaps), err)
		}
	}
}

func TestBuildStatusMatrix_DuplicateNameShowsWorst(t *testing.T) {
	t.Parallel()
	dup := func(statuses ...string) *compareSnapshot {
		s := &compareSnapshot{Hostname: "h"}
		for _, st := range statuses {
			s.Checks = append(s.Checks, compareCheck{Name: "Disk", Status: st})
		}
		return s
	}
	for _, tc := range []struct {
		have []string
		want string
	}{
		{[]string{"OK", "CRIT"}, "CRIT"},
		{[]string{"CRIT", "OK"}, "CRIT"},
		{[]string{"OK", "WARN", "OK"}, "WARN"},
		{[]string{"WARN", "CRIT", "WARN"}, "CRIT"},
		{[]string{"INFO", "OK"}, "INFO"},
		{[]string{"OK", "ERROR"}, "ERROR"},
		{[]string{"OK", "OK"}, "OK"},
	} {
		snaps := []*compareSnapshot{dup(tc.have...), dup("OK")}
		got := buildStatusMatrix(snaps, collectCheckNames(snaps))["Disk"][0]
		if got != tc.want {
			t.Errorf("%v: shown as %q, want %q", tc.have, got, tc.want)
		}
	}
}

func TestBuildStatusMatrix_DuplicateNameDiffersFromClean(t *testing.T) {
	t.Parallel()
	snaps, err := readCompareStream(strings.NewReader(
		`{"hostname":"a","checks":[{"name":"Disk","status":"OK"},{"name":"Disk","status":"CRIT"}]}` + "\n" +
			`{"hostname":"b","checks":[{"name":"Disk","status":"OK"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	st := buildStatusMatrix(snaps, collectCheckNames(snaps))["Disk"]
	if !statusesDiffer(st) {
		t.Fatalf("a CRIT listed after an OK hid the difference: %v", st)
	}
}

func TestRunDecode_RejectsForeignDocuments(t *testing.T) {
	for _, doc := range []string{`{}`, `null`, `{"error":"denied"}`, `[]`, `{"verdict":""}`, `{"verdict":"OK"}`, `{"checks":[]}`} {
		for _, jsonOut := range []bool{false, true} {
			p := filepath.Join(t.TempDir(), "blob.txt")
			if err := os.WriteFile(p, []byte(share.Encode([]byte(doc))), 0o600); err != nil {
				t.Fatal(err)
			}
			c := newBareDecodeCmd()
			if jsonOut {
				_ = c.Flags().Set("json", "true")
			}
			var err error
			out := captureStdout(t, func() { err = runDecode(c, []string{p}) })
			if err == nil || !strings.Contains(err.Error(), "not a dsd health report") {
				t.Errorf("%s (json=%v): want a 'not a dsd health report' error, got %v", doc, jsonOut, err)
			}
			if out != "" {
				t.Errorf("%s (json=%v): wrote %q to stdout for a rejected document", doc, jsonOut, out)
			}
		}
	}
}

// Does not fire: an older report without coverage, top_catch or demo, and a
// clean host with empty lists.
func TestRunDecode_AcceptsOldAndCleanReports(t *testing.T) {
	for _, doc := range []string{
		decodeReportJSON,
		`{"hostname":"web01","verdict":"OK","checks":[],"insights":[]}`,
		`{"hostname":"web01","os":"Linux","version":"1.0.0","verdict":"OK","counts":{},"checks":[{"name":"Disk","status":"OK"}]}`,
	} {
		p := filepath.Join(t.TempDir(), "blob.txt")
		if err := os.WriteFile(p, []byte(share.Encode([]byte(doc))), 0o600); err != nil {
			t.Fatal(err)
		}
		var err error
		out := captureStdout(t, func() { err = runDecode(newBareDecodeCmd(), []string{p}) })
		if err != nil || !strings.Contains(out, "web01") {
			t.Errorf("%s: err %v, output %q; want the report", doc, err, out)
		}
	}
}
