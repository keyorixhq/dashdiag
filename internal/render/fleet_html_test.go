package render

import (
	"html/template"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestGenerateFleetHTMLReport_Structure(t *testing.T) {
	t.Parallel()
	report := FleetReport{
		Date:             "2026-07-16 12:00:00 UTC",
		Version:          "v1.19.1",
		Verdict:          "CRIT",
		VerdictClass:     "crit",
		VerdictText:      "2 host(s) have critical issues or are unreachable.",
		Total:            3,
		CountOK:          1,
		CountWarn:        0,
		CountCrit:        1,
		CountUnreachable: 1,
		Year:             2026,
		Hosts: []FleetHostRow{
			{Host: "db01", Hostname: "db01.internal", Status: "CRIT", StatusClass: "crit", Crit: 2, Warn: 1, TopIssue: "disk at 98%", ElapsedMs: 1234},
			{Host: "web01", Status: "OK", StatusClass: "ok", ElapsedMs: 800},
			{Host: "10.0.0.9", Status: "UNREACHABLE", StatusClass: "error", TopIssue: "connection refused"},
		},
		Issues: []FleetIssueRow{
			{Scope: "fleet-wide", ScopeClass: "fleetwide", Level: "CRIT", LevelClass: "crit", Check: "Disk", Where: "1/2", Sample: "disk at 98%"},
			{Scope: "outlier", ScopeClass: "outlier", Level: "WARN", LevelClass: "warn", Check: "Memory", Where: "db01", Sample: "RAM at 87%"},
		},
	}

	html, err := buildFleetHTML(report)
	if err != nil {
		t.Fatalf("buildFleetHTML error: %v", err)
	}

	for _, want := range []string{
		"Fleet Health Report",
		"db01",
		"web01",
		"10.0.0.9",
		"CRIT",
		"disk at 98%",
		"connection refused",
		"fleet-wide",
		"fleetwide",
		"DashDiag",
		"v1.19.1",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("expected %q in fleet HTML output", want)
		}
	}
}

func TestGenerateFleetHTMLReport_AllOK(t *testing.T) {
	t.Parallel()
	report := FleetReport{
		Date:         "2026-07-16 12:00:00 UTC",
		Version:      "v1.19.1",
		Verdict:      "OK",
		VerdictClass: "ok",
		VerdictText:  "All hosts are healthy.",
		Total:        2,
		CountOK:      2,
		Year:         2026,
		Hosts: []FleetHostRow{
			{Host: "web01", Status: "OK", StatusClass: "ok", ElapsedMs: 500},
			{Host: "web02", Status: "OK", StatusClass: "ok", ElapsedMs: 600},
		},
	}

	html, err := buildFleetHTML(report)
	if err != nil {
		t.Fatalf("buildFleetHTML error: %v", err)
	}
	if !strings.Contains(html, "All hosts are healthy") {
		t.Errorf("expected healthy verdict text in fleet HTML")
	}
	// No issues section when Issues slice is empty.
	if strings.Contains(html, "Fleet Issues") {
		t.Errorf("Fleet Issues section should be absent when there are no issues")
	}
}

func TestGenerateFleetHTMLReport_Branded(t *testing.T) {
	prev := brandOverride
	SetBrand(Brand{Company: "Acme MSP"})
	defer SetBrand(prev)

	report := FleetReport{
		Date:         "2026-07-16 12:00:00 UTC",
		Version:      "v1.19.1",
		Verdict:      "OK",
		VerdictClass: "ok",
		VerdictText:  "All hosts are healthy.",
		Total:        1,
		CountOK:      1,
		Year:         2026,
		Hosts:        []FleetHostRow{{Host: "web01", Status: "OK", StatusClass: "ok"}},
	}

	html, err := buildFleetHTML(report)
	if err != nil {
		t.Fatalf("buildFleetHTML error: %v", err)
	}
	if !strings.Contains(html, "Acme MSP") {
		t.Errorf("branded report should contain company name")
	}
	if !strings.Contains(html, "powered by") {
		t.Errorf("branded report should retain DashDiag attribution")
	}
}

// TestBuildFleetHTML_Logo covers buildFleetHTML's b.Logo != "" branch —
// every other test in this file only ever sets Company, never Logo.
func TestBuildFleetHTML_Logo(t *testing.T) {
	prev := brandOverride
	SetBrand(Brand{Logo: "data:image/png;base64,AAAA"})
	defer SetBrand(prev)

	report := FleetReport{
		Date: "2026-07-16 12:00:00 UTC", Version: "v1.19.1",
		Verdict: "OK", VerdictClass: "ok", VerdictText: "All hosts are healthy.",
		Total: 1, CountOK: 1, Year: 2026,
		Hosts: []FleetHostRow{{Host: "web01", Status: "OK", StatusClass: "ok"}},
	}

	html, err := buildFleetHTML(report)
	if err != nil {
		t.Fatalf("buildFleetHTML error: %v", err)
	}
	if !strings.Contains(html, `class="brand-logo"`) {
		t.Errorf("expected a rendered logo <img>, got:\n%s", html)
	}
}

// TestBuildFleetHTML_RejectedLogoOmitted covers buildFleetHTML's
// logoDataURI error branch: a rejected logo must not prevent the report
// from rendering.
func TestBuildFleetHTML_RejectedLogoOmitted(t *testing.T) {
	prev := brandOverride
	SetBrand(Brand{Logo: "http://insecure.example/logo.png"})
	defer SetBrand(prev)

	report := FleetReport{
		Date: "2026-07-16 12:00:00 UTC", Version: "v1.19.1",
		Verdict: "OK", VerdictClass: "ok", VerdictText: "All hosts are healthy.",
		Total: 1, CountOK: 1, Year: 2026,
		Hosts: []FleetHostRow{{Host: "web01", Status: "OK", StatusClass: "ok"}},
	}

	html, err := buildFleetHTML(report)
	if err != nil {
		t.Fatalf("buildFleetHTML error: %v", err)
	}
	if strings.Contains(html, `class="brand-logo"`) {
		t.Errorf("a rejected logo must not render an <img>, got:\n%s", html)
	}
}

func TestGenerateFleetHTMLReport_WritesFile(t *testing.T) {
	dir := t.TempDir()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(orig) }()

	report := FleetReport{
		Date:         "2026-07-16 12:00:00 UTC",
		Version:      "v1.19.1",
		Verdict:      "OK",
		VerdictClass: "ok",
		VerdictText:  "All hosts are healthy.",
		Total:        1,
		CountOK:      1,
		Year:         2026,
		Hosts:        []FleetHostRow{{Host: "web01", Status: "OK", StatusClass: "ok"}},
	}
	path, err := GenerateFleetHTMLReport(report)
	if err != nil {
		t.Fatalf("GenerateFleetHTMLReport error: %v", err)
	}
	if _, statErr := os.Stat(path); statErr != nil {
		t.Fatalf("report file not created at %q: %v", path, statErr)
	}
	data, err := os.ReadFile(path) //nolint:gosec // test-controlled path in t.TempDir()
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !strings.Contains(string(data), "<!DOCTYPE html>") {
		t.Errorf("written file does not look like HTML")
	}
}

// TestBuildFleetHTML_YearZero covers the Year==0 auto-fill branch in buildFleetHTML.
func TestBuildFleetHTML_YearZero(t *testing.T) {
	t.Parallel()
	report := FleetReport{
		Date: "2026-07-16 12:00:00 UTC", Version: "v1.19.1",
		Verdict: "OK", VerdictClass: "ok",
		VerdictText: "All hosts are healthy.",
		Total:       1, CountOK: 1,
		// Year intentionally zero — buildFleetHTML must fill it from time.Now().
		Hosts: []FleetHostRow{{Host: "web01", Status: "OK", StatusClass: "ok"}},
	}
	html, err := buildFleetHTML(report)
	if err != nil {
		t.Fatalf("buildFleetHTML error: %v", err)
	}
	if !strings.Contains(html, "All hosts are healthy") {
		t.Errorf("expected verdict text in fleet HTML output")
	}
}

// TestBuildFleetHTML_TruncatesOversizedFields is the regression test for
// internal-render-01-05: FleetHostRow/FleetIssueRow string fields are
// populated per remote fleet member with no length cap. A compromised or
// misbehaving remote host self-reporting a huge hostname/issue string must
// not bloat the rendered report unboundedly.
func TestBuildFleetHTML_TruncatesOversizedFields(t *testing.T) {
	t.Parallel()
	huge := strings.Repeat("x", 5000)
	report := FleetReport{
		Date: "2026-07-16 12:00:00 UTC", Version: "v1.19.1",
		Verdict: "CRIT", VerdictClass: "crit",
		VerdictText: "1 host has critical issues.",
		Total:       1, CountCrit: 1, Year: 2026,
		Hosts:        []FleetHostRow{{Host: "db01", Hostname: huge, Status: "CRIT", StatusClass: "crit", TopIssue: huge}},
		Issues:       []FleetIssueRow{{Scope: "outlier", ScopeClass: "outlier", Level: "CRIT", LevelClass: "crit", Check: huge, Where: "db01", Sample: huge}},
		Consequences: []string{huge},
	}
	html, err := buildFleetHTML(report)
	if err != nil {
		t.Fatalf("buildFleetHTML error: %v", err)
	}
	if strings.Contains(html, huge) {
		t.Error("buildFleetHTML did not truncate an oversized field")
	}
}

// TestBuildFleetHTML_TemplateExecuteError covers the template.Execute error branch.
// Not parallel — swaps the package-level fleetHTMLTmpl.
func TestBuildFleetHTML_TemplateExecuteError(t *testing.T) {
	orig := fleetHTMLTmpl
	// Parses fine but fails at Execute (missing sub-template).
	fleetHTMLTmpl = template.Must(template.New("bad").Parse(`{{template "missing" .}}`))
	defer func() { fleetHTMLTmpl = orig }()

	report := FleetReport{Year: 2026, Hosts: []FleetHostRow{{Host: "h1", Status: "OK", StatusClass: "ok"}}}
	if _, err := buildFleetHTML(report); err == nil {
		t.Error("expected error from broken template, got nil")
	}
}

// TestGenerateFleetHTMLReport_BuildError covers the buildFleetHTML error
// propagation path inside GenerateFleetHTMLReport: a broken package-level
// template causes the function to return an error before it tries to write.
// Not parallel — swaps the package-level fleetHTMLTmpl.
func TestGenerateFleetHTMLReport_BuildError(t *testing.T) {
	orig := fleetHTMLTmpl
	fleetHTMLTmpl = template.Must(template.New("bad").Parse(`{{template "missing" .}}`))
	defer func() { fleetHTMLTmpl = orig }()

	report := FleetReport{Year: 2026, Hosts: []FleetHostRow{{Host: "h1", Status: "OK", StatusClass: "ok"}}}
	if _, err := GenerateFleetHTMLReport(report); err == nil {
		t.Error("expected error when template execution fails, got nil")
	}
}

// TestGenerateFleetHTMLReport_WriteFails covers the os.WriteFile error branch
// by making the CWD read-only. The root-bypass skips cleanly via CreateTemp.
func TestGenerateFleetHTMLReport_WriteFails(t *testing.T) {
	dir := t.TempDir()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(orig) }()

	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	// Root ignores permission bits — skip instead of producing a false pass.
	if f, err := os.CreateTemp(dir, "rootcheck-*"); err == nil {
		f.Close()
		_ = os.Remove(f.Name())
		t.Skip("running as root; directory-permission restriction cannot be triggered")
	}

	report := FleetReport{
		Date: "2026-07-16 12:00:00 UTC", Version: "v1.19.1",
		Verdict: "OK", VerdictClass: "ok", VerdictText: "All hosts are healthy.",
		Total: 1, CountOK: 1, Year: 2026,
		Hosts: []FleetHostRow{{Host: "web01", Status: "OK", StatusClass: "ok"}},
	}
	if _, err := GenerateFleetHTMLReport(report); err == nil {
		t.Error("expected error writing to read-only directory")
	}
}

// TestBuildFleetHTML_YearDefaultsToCurrent pins what YearZero leaves open: a
// zero Year is replaced by the current year, and that year (not "0") reaches
// the footer. The year is read before and after the call so a New Year
// rollover mid-test cannot fail it.
func TestBuildFleetHTML_YearDefaultsToCurrent(t *testing.T) {
	t.Parallel()
	report := FleetReport{
		Verdict: "OK", VerdictClass: "ok",
		Total: 1, CountOK: 1,
		Hosts: []FleetHostRow{{Host: "web01", Status: "OK", StatusClass: "ok"}},
	}
	before := time.Now().Year()
	html, err := buildFleetHTML(report)
	after := time.Now().Year()
	if err != nil {
		t.Fatalf("buildFleetHTML error: %v", err)
	}
	if !strings.Contains(html, "© "+strconv.Itoa(before)) && !strings.Contains(html, "© "+strconv.Itoa(after)) {
		t.Errorf("footer should carry the current year (%d), got no matching %q in output", before, "© YYYY")
	}
	if strings.Contains(html, "© 0 ") {
		t.Error("footer must not render the unset Year as 0")
	}
}
