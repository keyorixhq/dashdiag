package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// logoReportBuilders lists every HTML report builder that prints the brand bar.
// TestLogoReportBuildersCoverEveryBrandedFile fails if a new file renders the
// bar and is missing here, so the table cannot silently fall behind.
func logoReportBuilders(t *testing.T) map[string]func() string {
	t.Helper()
	return map[string]func() string{
		"html.go": func() string {
			out, err := buildHTML(sampleSnap("OK"), nil, time.Second, nil)
			if err != nil {
				t.Fatalf("buildHTML: %v", err)
			}
			return out
		},
		"fleet_html.go": func() string {
			out, err := buildFleetHTML(FleetReport{
				Date: "2026-07-16 12:00:00 UTC", Version: "v1", Verdict: "OK", VerdictClass: "ok",
				VerdictText: "ok", Total: 1, CountOK: 1, Year: 2026,
				Hosts: []FleetHostRow{{Host: "web01", Status: "OK", StatusClass: "ok"}},
			})
			if err != nil {
				t.Fatalf("buildFleetHTML: %v", err)
			}
			return out
		},
		"wave_html.go": func() string {
			out, err := buildWaveHTML(WaveReport{
				Date: "2026-07-16 12:00:00 UTC", Version: "v1", Verdict: "PASS", VerdictClass: "ok",
				VerdictText: "ok", Total: 1, CountPass: 1, Year: 2026,
				Pairs: []WavePairRow{{Source: "a", Destination: "b", Verdict: "PASS", VerdictClass: "ok"}},
			})
			if err != nil {
				t.Fatalf("buildWaveHTML: %v", err)
			}
			return out
		},
		"guest_html.go": func() string {
			return GuestReportHTML("id", "host", "now", nil, "ok", "fine")
		},
	}
}

func TestLogoReportsDisclosureParity(t *testing.T) {
	cases := []struct {
		name     string
		logo     string
		external bool
		rendered bool
	}{
		{"https", "https://tracker.example.com/logo.png", true, true},
		{"data png", "data:image/png;base64,AAAA", false, true},
		{"file png", "", false, true}, // filled in below with a real file
	}
	png := filepath.Join(t.TempDir(), "logo.png")
	if err := os.WriteFile(png, []byte("\x89PNG\r\n\x1a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases[2].logo = png

	for builder, build := range logoReportBuilders(t) {
		for _, tc := range cases {
			t.Run(builder+"/"+tc.name, func(t *testing.T) {
				resetBrand(t)
				SetBrand(Brand{Company: "Acme", Logo: tc.logo})
				out := build()
				if !strings.Contains(out, `class="brand-logo"`) {
					t.Fatalf("logo <img> missing")
				}
				hasNotice := strings.Contains(out, "brand-logo-disclosure")
				hasPolicy := strings.Contains(out, `referrerpolicy="no-referrer"`)
				if tc.external {
					if !hasNotice || !strings.Contains(out, "tracker.example.com") {
						t.Errorf("https logo: visible notice naming the host is missing")
					}
					if !hasPolicy {
						t.Errorf("https logo: referrerpolicy=\"no-referrer\" is missing")
					}
					if !strings.Contains(out, `loading="lazy"`) {
						t.Errorf("https logo: loading=\"lazy\" is missing")
					}
				} else if hasNotice {
					t.Errorf("self-contained logo must not carry the external notice")
				}
			})
		}
	}
}

// TestLogoReportsRejectSVGData: SVG is rejected in data: URIs too, in any case
// and with parameters, and the report renders without the logo.
func TestLogoReportsRejectSVGData(t *testing.T) {
	for _, logo := range []string{
		"data:image/svg+xml;base64,PHN2Zy8+",
		"data:image/svg+xml,<svg/>",
		"DATA:IMAGE/SVG+XML;base64,PHN2Zy8+",
		"Data:Image/Svg+Xml;charset=utf-8;base64,PHN2Zy8+",
		"data:image/svg+xml ;base64,PHN2Zy8+",
		"data:image/SVG+xml;utf8,%3Csvg%3E",
	} {
		_, err := logoDataURI(logo)
		if err == nil {
			t.Errorf("logoDataURI(%q) accepted an SVG data: URI", logo)
			continue
		}
		if !strings.Contains(err.Error(), "SVG rejected") {
			t.Errorf("logoDataURI(%q) error %q lacks the SVG explanation", logo, err)
		}
	}
	// Raster data: URIs, any case, still pass.
	for _, logo := range []string{"data:image/png;base64,AAAA", "DATA:IMAGE/PNG;base64,AAAA"} {
		if _, err := logoDataURI(logo); err != nil {
			t.Errorf("logoDataURI(%q) rejected a raster logo: %v", logo, err)
		}
	}
}

// TestLogoReportBuildersCoverEveryBrandedFile finds the report builders by what
// they render (the brand bar) and checks the parity table lists each of them,
// and that no file but brand.go prints its own <img class="brand-logo">.
func TestLogoReportBuildersCoverEveryBrandedFile(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	table := logoReportBuilders(t)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "brand.go" {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		s := string(src)
		if strings.Contains(s, `<img class="brand-logo"`) {
			t.Errorf("%s prints its own brand logo <img>; use the shared brand bar in brand.go", f)
		}
		usesBar := strings.Contains(s, `template "brandbar"`) || strings.Contains(s, "brandBarHTML()")
		if _, listed := table[f]; usesBar && !listed {
			t.Errorf("%s renders the brand bar but is not in logoReportBuilders", f)
		}
		if _, listed := table[f]; listed && !usesBar {
			t.Errorf("%s is in logoReportBuilders but does not render the shared brand bar", f)
		}
	}
}

// TestReportsLoadNoRemoteResourcesWithoutLogo: with no https logo, opening any
// report must not make a request (no fonts, scripts, styles, frames, remote images).
func TestReportsLoadNoRemoteResourcesWithoutLogo(t *testing.T) {
	resetBrand(t)
	SetBrand(Brand{Company: "Acme", Logo: "data:image/png;base64,AAAA"})
	for builder, build := range logoReportBuilders(t) {
		out := strings.ToLower(build())
		for _, bad := range []string{"<link ", "<script", "@import", "url(", "<iframe", "<embed", "<object", "<img src=\"http", "src=\"http", "src=\"//"} {
			if strings.Contains(out, bad) {
				t.Errorf("%s: report contains %q, which can fetch a remote resource when opened", builder, bad)
			}
		}
	}
}
