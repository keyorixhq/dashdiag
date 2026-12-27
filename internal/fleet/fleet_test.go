package fleet

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestParseHealth_CritsAndWarns(t *testing.T) {
	js := `{"hostname":"web1","version":"v0.6.1","insights":[
		{"check":"Disk","level":"CRIT","message":"disk 95% full"},
		{"check":"SSH","level":"WARN","message":"password auth enabled"},
		{"check":"Net","level":"WARN","message":"high retrans"},
		{"check":"Info","level":"INFO","message":"ignored"}
	]}`
	var r Result
	if ok := parseHealth([]byte(js), &r); !ok {
		t.Fatal("expected parse ok")
	}
	if r.Hostname != "web1" || r.Version != "v0.6.1" {
		t.Errorf("meta wrong: %+v", r)
	}
	if r.Crit != 1 || r.Warn != 2 {
		t.Errorf("counts = crit %d warn %d, want 1/2", r.Crit, r.Warn)
	}
	if r.Worst != "CRIT" || r.TopIssue != "disk 95% full" {
		t.Errorf("worst=%q top=%q", r.Worst, r.TopIssue)
	}
}

// TestParseHealth_SanitizesControlChars guards Finding internal-fleet-01-03:
// a compromised or malicious host in the fleet can return a `dsd health
// --json` document whose hostname/version/insight fields carry ANSI/OSC
// escape sequences; parseHealth is the single place every fleet result is
// parsed, and none of Hostname/Version/Issue.Check/Level/Message were
// stripped of control bytes before being stored for later rendering. The
// payload is built via json.Marshal (rather than a hand-typed JSON literal)
// so the ESC byte round-trips through a proper JSON string escape, exactly
// as it would coming from a real remote host.
func TestParseHealth_SanitizesControlChars(t *testing.T) {
	esc := string(rune(0x1b))
	evil := "evil" + esc + "name"
	type insight struct {
		Check   string `json:"check"`
		Level   string `json:"level"`
		Message string `json:"message"`
	}
	payload := struct {
		Hostname string    `json:"hostname"`
		Version  string    `json:"version"`
		Insights []insight `json:"insights"`
	}{
		Hostname: evil,
		Version:  evil,
		Insights: []insight{{Check: evil, Level: "CRIT", Message: evil}},
	}
	js, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}

	var r Result
	if ok := parseHealth(js, &r); !ok {
		t.Fatal("expected parse ok")
	}
	if strings.ContainsRune(r.Hostname, 0x1b) {
		t.Errorf("Hostname still contains a raw ESC byte: %q", r.Hostname)
	}
	if strings.ContainsRune(r.Version, 0x1b) {
		t.Errorf("Version still contains a raw ESC byte: %q", r.Version)
	}
	if strings.ContainsRune(r.TopIssue, 0x1b) {
		t.Errorf("TopIssue still contains a raw ESC byte: %q", r.TopIssue)
	}
	if len(r.Issues) != 1 {
		t.Fatalf("expected 1 issue, got %d", len(r.Issues))
	}
	if strings.ContainsRune(r.Issues[0].Check, 0x1b) || strings.ContainsRune(r.Issues[0].Message, 0x1b) {
		t.Errorf("Issue still contains a raw ESC byte: %+v", r.Issues[0])
	}
}

func TestParseHealth_WarnOnly(t *testing.T) {
	js := `{"hostname":"h","insights":[{"check":"SSH","level":"WARN","message":"w1"}]}`
	var r Result
	parseHealth([]byte(js), &r)
	if r.Worst != "WARN" || r.TopIssue != "w1" {
		t.Errorf("worst=%q top=%q", r.Worst, r.TopIssue)
	}
}

func TestParseHealth_Clean(t *testing.T) {
	var r Result
	parseHealth([]byte(`{"hostname":"h","insights":[]}`), &r)
	if r.Worst != "OK" || r.Crit != 0 || r.Warn != 0 {
		t.Errorf("clean host wrong: %+v", r)
	}
}

func TestParseHealth_BannerPrefix(t *testing.T) {
	// dsd prints a one-line banner to stdout before JSON in some modes.
	js := "⚡ DashDiag (dsd) v0.6.1 — web1\n{\"hostname\":\"web1\",\"insights\":[]}"
	var r Result
	if ok := parseHealth([]byte(js), &r); !ok {
		t.Fatal("should skip banner and parse JSON")
	}
	if r.Hostname != "web1" {
		t.Errorf("hostname = %q", r.Hostname)
	}
}

func TestParseHealth_Garbage(t *testing.T) {
	var r Result
	if ok := parseHealth([]byte("ssh: connect to host: Connection refused"), &r); ok {
		t.Error("garbage should not parse")
	}
}

// Valid JSON that is NOT a dsd health document (no "insights" key) must be
// rejected, not counted as a healthy/reachable host — otherwise a foreign tool's
// output or an error object hides a genuinely failing remote.
func TestParseHealth_NonHealthJSON(t *testing.T) {
	for _, js := range []string{
		`{}`,
		`{"error":"command not found: dsd","level":"CRIT"}`,
		`{"hostname":"h","version":"v9"}`, // looks dsd-ish but no insights key
	} {
		var r Result
		if ok := parseHealth([]byte(js), &r); ok {
			t.Errorf("non-health JSON %q must be rejected (got reachable/OK)", js)
		}
	}
}

func TestWorstExitCode(t *testing.T) {
	cases := []struct {
		name string
		in   []Result
		want int
	}{
		{"all ok", []Result{{Reachable: true, Worst: "OK"}}, 0},
		{"a warn", []Result{{Reachable: true, Worst: "OK"}, {Reachable: true, Worst: "WARN"}}, 1},
		{"a crit", []Result{{Reachable: true, Worst: "WARN"}, {Reachable: true, Worst: "CRIT"}}, 2},
		{"unreachable", []Result{{Reachable: false, Worst: "ERROR"}}, 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := WorstExitCode(c.in); got != c.want {
				t.Errorf("WorstExitCode = %d, want %d", got, c.want)
			}
		})
	}
}

func TestSortByHost(t *testing.T) {
	in := []Result{{Host: "web2"}, {Host: "db1"}, {Host: "web1"}}
	out := SortByHost(in)
	if out[0].Host != "db1" || out[1].Host != "web1" || out[2].Host != "web2" {
		t.Errorf("sort order wrong: %v", []string{out[0].Host, out[1].Host, out[2].Host})
	}
	// original not mutated
	if in[0].Host != "web2" {
		t.Error("SortByHost mutated input")
	}
}

func TestSummarize(t *testing.T) {
	results := []Result{
		{Host: "web2", Reachable: true, Worst: "OK"},
		{Host: "db1", Reachable: true, Worst: "CRIT", Crit: 2},
		{Host: "web1", Reachable: true, Worst: "WARN", Warn: 1},
		{Host: "cache1", Reachable: false, Worst: "ERROR", Error: "Connection refused"},
		{Host: "app1", Reachable: true, Worst: "OK"},
	}

	s := Summarize(results)

	if s.Total != 5 {
		t.Errorf("total = %d, want 5", s.Total)
	}
	if s.Counts != (Counts{OK: 2, WARN: 1, CRIT: 1, Unreachable: 1}) {
		t.Errorf("counts = %+v, want ok2 warn1 crit1 unreachable1", s.Counts)
	}
	// Any CRIT or unreachable host → fleet verdict CRIT / exit 2.
	if s.Verdict != "CRIT" || s.ExitCode != 2 {
		t.Errorf("verdict=%q exit=%d, want CRIT/2", s.Verdict, s.ExitCode)
	}
	// Hosts must be sorted by host string (same order as the table).
	wantOrder := []string{"app1", "cache1", "db1", "web1", "web2"}
	for i, h := range wantOrder {
		if s.Hosts[i].Host != h {
			t.Errorf("hosts[%d] = %q, want %q (sorted)", i, s.Hosts[i].Host, h)
		}
	}
	// Summarize must not mutate the caller's slice order.
	if results[0].Host != "web2" {
		t.Error("Summarize mutated input order")
	}
}

// An unreachable-only fleet is CRIT-severity, not OK — the verdict must reflect
// that a host we could not check is a problem, matching WorstExitCode.
func TestSummarize_UnreachableIsCrit(t *testing.T) {
	s := Summarize([]Result{{Host: "h", Reachable: false, Worst: "ERROR"}})
	if s.Verdict != "CRIT" || s.ExitCode != 2 || s.Counts.Unreachable != 1 {
		t.Errorf("got verdict=%q exit=%d unreachable=%d, want CRIT/2/1", s.Verdict, s.ExitCode, s.Counts.Unreachable)
	}
}

// A clean fleet rolls up to OK/0.
func TestSummarize_AllOK(t *testing.T) {
	s := Summarize([]Result{
		{Host: "a", Reachable: true, Worst: "OK"},
		{Host: "b", Reachable: true, Worst: "OK"},
	})
	if s.Verdict != "OK" || s.ExitCode != 0 || s.Counts.OK != 2 {
		t.Errorf("got verdict=%q exit=%d ok=%d, want OK/0/2", s.Verdict, s.ExitCode, s.Counts.OK)
	}
}

// A fleet with a WARN as its worst (no CRIT, no unreachable) rolls up to
// WARN/1 — the middle rung of Summarize's exit-code switch that
// TestSummarize (which mixes in a CRIT) never exercises on its own.
func TestSummarize_WarnOnly(t *testing.T) {
	s := Summarize([]Result{
		{Host: "a", Reachable: true, Worst: "OK"},
		{Host: "b", Reachable: true, Worst: "WARN", Warn: 1},
	})
	if s.Verdict != "WARN" || s.ExitCode != 1 {
		t.Errorf("got verdict=%q exit=%d, want WARN/1", s.Verdict, s.ExitCode)
	}
}

func TestOptionsDefaults(t *testing.T) {
	o := Options{}.withDefaults()
	if o.RemoteCmd == "" || o.Concurrency == 0 || o.ConnectTimeout == 0 || o.RunTimeout == 0 || o.RemoteBinDir == "" {
		t.Errorf("defaults not filled: %+v", o)
	}
}

// TestValidateRemoteCmd guards THREAT_MODEL_CLI.md F-2: shell metacharacters in
// --remote-cmd would execute on the remote host's shell. The default value must
// be accepted; injected variants must be rejected before any SSH connection.
func TestValidateRemoteCmd(t *testing.T) {
	t.Parallel()
	good := []string{
		"dsd health --json",
		"dsd health deep --json",
		"/usr/local/bin/dsd health --json",
	}
	for _, cmd := range good {
		if err := validateRemoteCmd(cmd); err != nil {
			t.Errorf("validateRemoteCmd(%q) = %v, want nil", cmd, err)
		}
	}
	bad := []string{
		"dsd health; rm -rf /",
		"dsd health | tee /tmp/out",
		"dsd health & evil",
		"dsd health && evil",
		"`id`",
		"$(whoami)",
		"dsd health --json > /tmp/out",
		"dsd health --json < /dev/null",
		"dsd health\nrm -rf /",
		"dsd health\rrm -rf /",
	}
	for _, cmd := range bad {
		if err := validateRemoteCmd(cmd); err == nil {
			t.Errorf("validateRemoteCmd(%q) = nil, want rejection", cmd)
		}
	}
}

// TestRun_RejectsInvalidRemoteCmd covers Run's own validateRemoteCmd
// early-return (fleet.go:149-151): a malicious --remote-cmd must short-
// circuit Run before it ever touches ssh/scp for any host, not just be
// rejected by validateRemoteCmd in isolation.
func TestRun_RejectsInvalidRemoteCmd(t *testing.T) {
	t.Parallel()
	_, err := Run(context.Background(), []string{"example.invalid"}, Options{RemoteCmd: "; rm -rf /"})
	if err == nil {
		t.Fatal("Run with a shell-metacharacter --remote-cmd should return an error, got nil")
	}
	if !strings.Contains(err.Error(), "forbidden shell character") {
		t.Errorf("Run() error = %v, want a validateRemoteCmd rejection", err)
	}
}

// TestShellQuote guards the defense-in-depth quoting around the remote
// chmod/exec command string: a path with a space or an embedded single quote
// must round-trip safely inside a single-quoted shell argument.
func TestShellQuote(t *testing.T) {
	cases := []struct{ in, want string }{
		{"/tmp/dsd-fleet", "'/tmp/dsd-fleet'"},
		{"/tmp/with space/dsd-fleet", "'/tmp/with space/dsd-fleet'"},
		{"/tmp/o'brien/dsd-fleet", `'/tmp/o'\''brien/dsd-fleet'`},
	}
	for _, c := range cases {
		if got := shellQuote(c.in); got != c.want {
			t.Errorf("shellQuote(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestCapBuffer_TruncatesOversizedWrite covers capBuffer's partial-write
// branch directly: a single Write larger than the remaining capacity must
// be truncated to exactly fill the buffer, not silently dropped or grown
// past limit. The indirect exerciser (TestSSHRun_CapsOversizedStdout) never
// hits this because os/exec's io.Copy chunk size happens to divide evenly
// into sshOutputMaxBytes.
func TestCapBuffer_TruncatesOversizedWrite(t *testing.T) {
	t.Parallel()
	cb := &capBuffer{limit: 10}
	n, err := cb.Write(make([]byte, 15))
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if n != 15 {
		t.Errorf("Write() n = %d, want 15 (io.Writer contract: report all bytes accepted)", n)
	}
	if cb.buf.Len() != 10 {
		t.Errorf("buf.Len() = %d, want 10 (truncated to limit)", cb.buf.Len())
	}

	// A second Write once already at limit must be a pure no-op.
	n2, err := cb.Write([]byte("more"))
	if err != nil {
		t.Fatalf("Write (at limit): %v", err)
	}
	if n2 != 4 {
		t.Errorf("Write() n = %d, want 4", n2)
	}
	if cb.buf.Len() != 10 {
		t.Errorf("buf.Len() after write-at-limit = %d, want unchanged 10", cb.buf.Len())
	}
}

func TestValidateHost_IPv6ZoneCharacters(t *testing.T) {
	t.Parallel()
	for _, h := range []string{
		"[fe80::1%eth0]", "u@[fe80::1%en0.1]", "[fe80::1%vlan_10]", "[fe80::1%br-lan]",
	} {
		if err := ValidateHost(h); err != nil {
			t.Errorf("%q rejected: %v", h, err)
		}
	}
	for _, h := range []string{
		"[fe80::1%eth0;id]", "[fe80::1%a b]", "[fe80::1%$(x)]", "[fe80::1%a/b]", "[fe80::1%`x`]",
		"[fe80::1%e\x00]", "[fe80::1%-oProxy]x", "[fe80::1%é]", "[fe80::1%a,b]",
	} {
		if err := ValidateHost(h); err == nil {
			t.Errorf("%q accepted", h)
		}
	}
}
