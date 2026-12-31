package render

import (
	"html/template"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/testutil/resource"
)

// Resource-oracle calibration (PD1). logoDataURI + brandBarHTML are linear string
// ops: measured ~10x amplification across 1 KB–500 KB (the 923x at 8 B is fixed
// overhead absorbed by the 1 MiB AllocFloor). factor 64 covers the linear ceiling
// with headroom. No goroutines spawned (measured Δ=0); the URL/data: branches do
// no filesystem I/O (the local-file branch is excluded by the target), so the
// disk/fd oracle is N/A.
const (
	pd1BrandAllocFactor = 64
	pd1MaxGoroutineDiff = 16
)

// FuzzBrandLogoNoAttrInjection is a D4 (terminal/report injection) oracle for
// the ONE place the HTML report deliberately bypasses html/template's escaping:
// logoDataURI returns a template.URL, which html/template emits VERBATIM (no
// escaping) into the report's <img src="..."> attribute. isSafeAttrURI is the
// only thing standing between an operator/automation-supplied DSD_BRAND_LOGO (or
// --logo) value and arbitrary HTML/JS injected into every branded report.
//
// Existing coverage: FuzzSanitizeThenRenderNoRawEscape covers the TERMINAL
// sanitizer (SanitizeControl). It does NOT cover the HTML report's template.URL
// bypass — this target does.
//
// Oracle (injection, not crash-only): whenever logoDataURI accepts a logo and
// returns a non-empty template.URL, that string must be safe to drop verbatim
// into a double-quoted HTML attribute — i.e. it must contain none of
// " ' < > ` and no control byte. If it ever does, the report can be broken out
// of the src attribute into arbitrary markup. The same property is then checked
// end-to-end through brandBarHTML() (the real report fragment builder): no raw
// control/ESC byte reaches the report, and no logo src value breaks its quoting.
//
// INVARIANT (see INVARIANTS.d note): a template.URL returned by logoDataURI is
// always HTML-attribute-safe; brandBarHTML never emits a raw control byte or an
// unbalanced src="..." attribute regardless of brand input.
//
// What this oracle does NOT verify: the company-name path (that goes through
// html.EscapeString, a stdlib guarantee, not re-derived here), the local
// file-path branch of logoDataURI (skipped on purpose so the fuzzer performs no
// filesystem reads as root), or the Markdown report renderer.

func isAttrSafe(s string) bool {
	if strings.ContainsAny(s, "\"'<>`") {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func FuzzBrandLogoNoAttrInjection(f *testing.F) {
	f.Add(uint8(0), "logos.example/mark.png")
	f.Add(uint8(0), "evil.example/x\"><script>alert(1)</script>")
	f.Add(uint8(1), "png;base64,AAAA")
	f.Add(uint8(1), "svg+xml,<script>alert(1)</script>")
	f.Add(uint8(2), "text/html,<script>alert(1)</script>")
	f.Add(uint8(0), "github.com/a`b")
	f.Add(uint8(3), "Acme \x1b[31mManaged")
	f.Add(uint8(1), "SVG+XML;base64,PHN2Zy8+")
	f.Add(uint8(2), "IMAGE/svg+xml ;utf8,<svg/>")
	f.Add(uint8(0), "tracker.example.com:8443/a?b=c&d=e")

	f.Fuzz(func(t *testing.T, kind uint8, body string) {
		// Drive the URL/data: branches of logoDataURI (where template.URL is
		// returned unescaped). The local-file branch is intentionally excluded so
		// the fuzzer never reads host files.
		var logo string
		switch kind % 4 {
		case 0:
			logo = "https://" + body
		case 1:
			logo = "data:image/" + body
		case 2:
			logo = "data:" + body
		default:
			logo = "" // unbranded-logo path; body still drives the company name
		}

		// End-to-end through the real report fragment builder. Note: the company
		// name is operator-supplied (--brand / DSD_BRAND_COMPANY) and is only
		// html.EscapeString'd, which does NOT strip C0/ESC control bytes — so this
		// oracle deliberately asserts the ATTRIBUTE-BREAKOUT property of the logo
		// src (the untrusted template.URL bypass), not control-freeness of the
		// operator company text (see the report's D4 section).
		SetBrand(Brand{Company: body, Logo: logo})
		defer SetBrand(Brand{})

		// Resource oracle: bound the allocation/time of the two live rendering
		// calls and record goroutine growth. The attr-safety assertions below are
		// unchanged and run outside the measured closure.
		var uri template.URL
		var err error
		var frag string
		rr := resource.Check(t, len(body), pd1BrandAllocFactor, func() {
			uri, err = logoDataURI(logo)
			frag = brandBarHTML()
		})
		if rr.GoroutineDiff > pd1MaxGoroutineDiff {
			t.Fatalf("goroutine growth: brand render left %d extra goroutines (input=%d B)", rr.GoroutineDiff, len(body))
		}

		if err == nil && uri != "" {
			// SVG is never accepted, in any case or with parameters.
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(string(uri))), "data:image/svg") {
				t.Fatalf("logoDataURI(%q) accepted an SVG logo %q", logo, string(uri))
			}
			if !isAttrSafe(string(uri)) {
				t.Fatalf("logoDataURI(%q) returned attr-unsafe template.URL %q — can break out of src=\"...\" and inject markup", logo, string(uri))
			}
		}
		// The external-host notice appears exactly when an https logo was accepted.
		wantNotice := err == nil && uri != "" && strings.HasPrefix(logo, "https://")
		if got := strings.Contains(frag, "brand-logo-disclosure"); got != wantNotice {
			t.Fatalf("disclosure notice present=%v, want %v (logo=%q)", got, wantNotice, logo)
		}
		// Every src="..." value must be quote-balanced: the char run after src="
		// up to the next " must not itself contain a stray quote-breaking char.
		for rest := frag; ; {
			i := strings.Index(rest, `src="`)
			if i < 0 {
				break
			}
			rest = rest[i+len(`src="`):]
			j := strings.IndexByte(rest, '"')
			if j < 0 {
				t.Fatalf("brandBarHTML emitted an unterminated src=\" attribute: %q", frag)
			}
			val := rest[:j]
			if strings.ContainsAny(val, "<>`") {
				t.Fatalf("brandBarHTML src attribute value %q contains markup-breaking chars (logo=%q)", val, logo)
			}
			rest = rest[j+1:]
		}
	})
}
