package taint

// No t.Parallel() anywhere in this file: the oracle is process-global state
// (marker, rules, recorded flows), so every test resets it and runs serially.

import (
	"strings"
	"testing"
)

func reset(t *testing.T) {
	t.Helper()
	Reset()
	ResetRules()
	SetFatal(Path, Host, Command, Query, Template)
	t.Cleanup(func() {
		Reset()
		ResetRules()
		SetMarker(DefaultMarker)
	})
}

func TestSinkRecordsUnexpectedFlow(t *testing.T) {
	reset(t)
	Sink(Path, "os.Open", "/etc/"+Marker())
	un, al := Flows()
	if len(un) != 1 || len(al) != 0 {
		t.Fatalf("flows = %d unexpected, %d allowed; want 1, 0", len(un), len(al))
	}
	v := un[0]
	if v.Class != Path || v.Op != "os.Open" || v.Form != "raw-prefix" || !strings.Contains(v.String(), "os.Open") {
		t.Errorf("violation = %+v", v)
	}
	var msg string
	Check(func(f string, a ...any) { msg = f })
	if !strings.HasPrefix(msg, "TAINT:") {
		t.Errorf("Check did not fail on a fatal-class flow: %q", msg)
	}
	if got := Summary(un); got != "path:1" {
		t.Errorf("Summary = %q", got)
	}
}

func TestSinkIgnoresShortAndCleanStrings(t *testing.T) {
	reset(t)
	before, hitsBefore := Stats()
	Sink(Command, "exec.Command", "ls")
	Sink(Command, "exec.Command", "a perfectly clean argument")
	after, hitsAfter := Stats()
	if after-before != 2 || hitsAfter != hitsBefore {
		t.Errorf("inspected +%d, hits +%d; want +2, +0", after-before, hitsAfter-hitsBefore)
	}
	if un, _ := Flows(); len(un) != 0 {
		t.Errorf("clean strings produced flows: %v", un)
	}
	Check(func(string, ...any) { t.Error("Check fired with no flows") })
}

func TestSinkDedupesAndUnknownClassIsPath(t *testing.T) {
	reset(t)
	for range 3 {
		Sink("bogus", "os.Stat", Marker()) // same call site: recorded once
	}
	un, _ := Flows()
	if len(un) != 1 || un[0].Class != Path {
		t.Fatalf("flows = %+v; want one Path flow", un)
	}
}

func TestExpectAndAllowRules(t *testing.T) {
	reset(t)
	done := Expect(Host, "dials its argument")
	Sink(Host, "net.Dial", Marker())
	done()
	un, al := Flows()
	if len(un) != 0 || len(al) != 1 || !strings.HasPrefix(al[0].Reason, "Expect: ") {
		t.Fatalf("Expect: unexpected=%v allowed=%v", un, al)
	}

	Reset()
	Allow(Rule{Class: Command, Op: "exec.*", Frame: "TestExpectAndAllowRules", Why: "runs it"})
	Sink(Command, "exec.Command", Marker())
	if un, al = Flows(); len(un) != 0 || len(al) != 1 || al[0].Reason != "Allow: runs it" {
		t.Fatalf("Allow: unexpected=%v allowed=%v", un, al)
	}

	// Rules that do not match leave the flow unexpected.
	for name, r := range map[string]Rule{
		"class": {Class: Host},
		"op":    {Op: "os.*"},
		"frame": {Frame: "no.such.Frame"},
		"root":  {Root: "/nowhere"},
		"func":  {Func: func(Violation) bool { return false }},
	} {
		Reset()
		ResetRules()
		Allow(r)
		Sink(Command, "exec.Command", Marker())
		if un, _ = Flows(); len(un) != 1 {
			t.Errorf("rule %q matched when it should not have: %v", name, un)
		}
	}

	Reset()
	ResetRules()
	Allow(Rule{Func: func(v Violation) bool { return v.Op == "exec.Command" }, Why: "func"})
	Sink(Command, "exec.Command", Marker())
	if _, al = Flows(); len(al) != 1 {
		t.Errorf("Func rule did not match: %v", al)
	}
}

func TestPathRootConfinement(t *testing.T) {
	reset(t)
	Allow(Rule{Class: Path, Root: "/base/dir", Why: "confined"})
	Sink(Path, "os.Open", "/base/dir/"+Marker())
	Sink(Path, "os.Create", "/base/dir/../../etc/"+Marker())
	un, al := Flows()
	if len(al) != 1 || len(un) != 1 || un[0].Op != "os.Create" {
		t.Fatalf("confinement: unexpected=%v allowed=%v", un, al)
	}

	Reset()
	ResetRules()
	Allow(Rule{Class: Path, Root: "/tmp/h/dsd-raw-*", Why: "glob"})
	Sink(Path, "os.Open", "/tmp/h/dsd-raw-123/"+Marker())
	Sink(Path, "os.Create", "/tmp/h/"+Marker()) // too shallow for the glob
	if un, al = Flows(); len(al) != 1 || len(un) != 1 {
		t.Fatalf("glob root: unexpected=%v allowed=%v", un, al)
	}
}

func TestUnder(t *testing.T) {
	root := t.TempDir()
	cases := []struct {
		p, root string
		want    bool
	}{
		{root + "/a", root, true},
		{root, root, false},
		{root + "/../x", root, false},
		{"/other/x", root, false},
		{"/tmp/h/dsd-raw-1/x", "/tmp/h/dsd-raw-*", true},
		{"/tmp/h/dsd-raw-1", "/tmp/h/dsd-raw-*", false},
		{"/tmp/h/other/x", "/tmp/h/dsd-raw-*", false},
		{"relative/x", "/definitely/not/cwd", false},
	}
	for _, c := range cases {
		if got := under(c.p, c.root); got != c.want {
			t.Errorf("under(%q, %q) = %v, want %v", c.p, c.root, got, c.want)
		}
	}
}

func TestSetMarkerAndNeedles(t *testing.T) {
	reset(t)
	defer func() {
		if recover() == nil {
			t.Error("short marker did not panic")
		}
	}()
	SetMarker("abcdefghij12")
	if Marker() != "abcdefghij12" {
		t.Errorf("Marker() = %q", Marker())
	}
	Sink(Query, "sql.Query", "select '"+Marker()+"'")
	if un, _ := Flows(); len(un) != 1 {
		t.Errorf("new marker not detected: %v", un)
	}
	forms := map[string]bool{}
	for _, n := range buildNeedles(DefaultMarker) {
		forms[n.form] = true
	}
	for _, want := range []string{"raw-prefix", "raw-suffix", "upper", "hex", "HEX", "b64+0", "b64url+1"} {
		if !forms[want] {
			t.Errorf("needle form %q missing (have %v)", want, forms)
		}
	}
	SetMarker("short") // panics: the deferred recover checks it
}

func TestSetFatalControlsCheck(t *testing.T) {
	reset(t)
	SetFatal(Host)
	Sink(Path, "os.Open", Marker())
	Check(func(string, ...any) { t.Error("non-fatal class made Check fail") })
	if un, _ := Flows(); len(un) != 1 {
		t.Errorf("non-fatal flow not recorded: %v", un)
	}
}

func TestURLSinkClassification(t *testing.T) {
	reset(t)
	hook(7, "http.Get", "https://"+Marker()+".example/x")
	hook(7, "http.Post", "https://example.com/"+Marker())
	un, _ := Flows()
	got := map[string]Class{}
	for _, v := range un {
		got[v.Op] = v.Class
	}
	if got["http.Get"] != Host || got["http.Post"] != URLTail {
		t.Errorf("url classes = %v", got)
	}
}

func TestStringHelpers(t *testing.T) {
	m := Marker()
	for _, s := range []string{"", "a", "ab", "abc"} {
		if !strings.Contains(Str(s), m) {
			t.Errorf("Str(%q) lost the marker", s)
		}
	}
	for i := range 7 {
		if got := PathStr(strings.Repeat("x", i)); !strings.Contains(got, m) {
			t.Errorf("PathStr(len %d) = %q lost the marker", i, got)
		}
	}
	if got := string(Bytes([]byte("abcd"))); !strings.Contains(got, m) {
		t.Errorf("Bytes lost the marker: %q", got)
	}
	if got := trunc(strings.Repeat("a", 200), 10); got != "aaaaaaaaaa..." {
		t.Errorf("trunc = %q", got)
	}
	if got := trunc("short", 10); got != "short" {
		t.Errorf("trunc short = %q", got)
	}
}

func TestOverlayGate(t *testing.T) {
	var msg string
	RequireOverlay(func(f string, a ...any) { msg = f })
	if Enabled() == (msg != "") {
		t.Errorf("Enabled()=%v but RequireOverlay message=%q", Enabled(), msg)
	}
}

func TestStackHelpers(t *testing.T) {
	if !isStd("os.Open") || !isStd("net/http.Get") || isStd("github.com/x/y.Fn") {
		t.Error("isStd misclassified")
	}
	if got := shortFile("/a/b/c/d.go"); got != "c/d.go" {
		t.Errorf("shortFile = %q", got)
	}
	if got := shortFile("d.go"); got != "d.go" {
		t.Errorf("shortFile bare = %q", got)
	}
	frames := []string{"os.Open /x/os/file.go:1", "github.com/me/app.Run app/run.go:9", "testing.tRunner testing/t.go:1"}
	if got := userFrames(frames); len(got) != 1 || !strings.HasPrefix(got[0], "github.com/me/app.Run") {
		t.Errorf("userFrames = %v", got)
	}
	if got := userFrames(frames[:1]); len(got) != 1 {
		t.Errorf("all-std stack should keep context, got %v", got)
	}
	if len(symbolize([]uintptr{})) == 0 {
		t.Error("symbolize returned nothing")
	}
	if !anyContains(frames, "app.Run") || anyContains(frames, "zzz") {
		t.Error("anyContains wrong")
	}
	if containsAny("nothing", nil) {
		t.Error("containsAny on empty needles")
	}
}
