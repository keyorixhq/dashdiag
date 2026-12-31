package render

import (
	"encoding/base64"
	"fmt"
	"html/template"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Brand carries white-label options for the HTML reports: the company name that
// appears in the header/footer and an optional logo. It lets an MSP or consultancy
// hand a client a report under its OWN brand while dsd keeps a small "powered by"
// attribution. Set via `--brand`/`--logo` flags or the DSD_BRAND_COMPANY /
// DSD_BRAND_LOGO env vars (env is convenient for an MSP that brands every run).
type Brand struct {
	Company string // e.g. "Acme Managed Services"
	Logo    string // file path, or a data:/https: URI, embedded self-contained
}

// brandOverride is the CLI/programmatic brand; env vars fill any blank field.
var brandOverride Brand

// SetBrand sets the active report brand (from --brand/--logo flags).
func SetBrand(b Brand) { brandOverride = b }

// activeBrand merges the CLI override with the environment fallback, so a report is
// branded whether the caller wired flags or just exported DSD_BRAND_* in its shell.
func activeBrand() Brand {
	b := brandOverride
	if b.Company == "" {
		b.Company = strings.TrimSpace(os.Getenv("DSD_BRAND_COMPANY"))
	}
	if b.Logo == "" {
		b.Logo = strings.TrimSpace(os.Getenv("DSD_BRAND_LOGO"))
	}
	return b
}

// maxLogoBytes caps an embedded logo so a report stays a small, emailable file. A
// logo larger than this is almost certainly a mistake (a photo, not a mark) — skip it.
const maxLogoBytes = 512 * 1024

// logoDataURI turns a logo reference into a self-contained data: URI (so the report
// remains a single file that survives email and offline viewing). A path is read and
// base64-embedded; an already-inline data:/https: URI passes through. Returns ("", nil) if
// the logo is absent; returns ("", error) for rejected inputs (SVG, non-image data: URIs,
// http:// URLs, unreadable or oversized files). A missing logo is never fatal to a report —
// callers should log the error but continue rendering. Typed template.URL so html/template
// does not strip the data: URI.
func logoDataURI(logo string) (template.URL, error) {
	logo = strings.TrimSpace(logo)
	if logo == "" {
		return "", nil
	}
	// Reject plain http:// — breaks the self-contained single-file invariant and
	// leaks report opens to the logo host. Only https:// is allowed as a URL.
	if strings.HasPrefix(logo, "http://") {
		return "", fmt.Errorf("http:// logo URLs are not supported; use https:// or a local file path") // NOSONAR — this branch REJECTS http:// input, it never dials out over it
	}
	if strings.HasPrefix(logo, "https://") {
		if !isSafeAttrURI(logo) {
			return "", fmt.Errorf("logo URL contains characters unsafe for an HTML attribute")
		}
		if len(logo) > maxLogoBytes {
			return "", fmt.Errorf("logo URL exceeds %d bytes", maxLogoBytes)
		}
		return template.URL(logo), nil //nolint:gosec // operator-supplied HTTPS URI, self-contained report
	}
	// Validate data: URIs — only raster image/* MIME types are safe to embed.
	// data:text/html or data:application/... can contain executable content, and
	// SVG is rejected here exactly as it is for a file path. The scheme and media
	// type are case-insensitive and may carry parameters.
	if len(logo) >= 5 && strings.EqualFold(logo[:5], "data:") {
		mt := dataURIMediaType(logo)
		if strings.HasPrefix(mt, "image/svg") {
			return "", fmt.Errorf("unsupported logo format %q: only PNG, JPEG, GIF, WEBP, ICO allowed (SVG rejected — can contain scripts)", mt)
		}
		if !strings.HasPrefix(mt, "image/") {
			return "", fmt.Errorf("data: logo URI must use an image/* MIME type")
		}
		if !isSafeAttrURI(logo) {
			return "", fmt.Errorf("logo data: URI contains characters unsafe for an HTML attribute")
		}
		// Unlike the file-path branch below, a data: URI is embedded verbatim with
		// no read to size-check first — apply the same maxLogoBytes cap here so a
		// caller-supplied (env var / --logo) data: URI can't bloat every report by
		// an arbitrary amount just because it skipped the file-read path.
		if len(logo) > maxLogoBytes {
			return "", fmt.Errorf("data: logo URI exceeds %d bytes", maxLogoBytes)
		}
		return template.URL(logo), nil //nolint:gosec // validated image/* data URI
	}
	// File path: clean the path to prevent directory traversal, then read and embed.
	logo = filepath.Clean(logo)
	mime := logoMIME(logo)
	// Only allow raster image types — SVG can contain executable JavaScript via
	// <script> elements and event handlers, which execute when the report is opened.
	switch mime {
	case "image/png", "image/jpeg", "image/gif", "image/webp", "image/x-icon":
		// allowed
	default:
		return "", fmt.Errorf("unsupported logo format %q: only PNG, JPEG, GIF, WEBP, ICO allowed (SVG rejected — can contain scripts)", filepath.Ext(logo))
	}
	data, err := os.ReadFile(logo) //nolint:gosec // operator-supplied brand asset path, cleaned above
	if err != nil {
		return "", fmt.Errorf("reading logo file: %w", err)
	}
	if len(data) == 0 || len(data) > maxLogoBytes {
		return "", fmt.Errorf("logo file %q is empty or exceeds %d bytes", logo, maxLogoBytes)
	}
	return template.URL(fmt.Sprintf("data:%s;base64,%s", mime, base64.StdEncoding.EncodeToString(data))), nil //nolint:gosec // self-generated data URI
}

// isSafeAttrURI reports whether s is safe to embed verbatim into an HTML
// src="..." attribute. logoDataURI returns https:// and data: logo URIs as
// template.URL, which html/template treats as pre-vetted and emits WITHOUT
// any escaping (per html/template's docs: "included verbatim in the template
// output") — so an operator-supplied (or automation-fed) URL/URI containing
// a quote, angle bracket, or backtick could break out of the attribute and
// inject arbitrary HTML/JS into the report. A well-formed https:// URL or
// base64 data: URI never legitimately needs any of these characters.
func isSafeAttrURI(s string) bool {
	return !strings.ContainsAny(s, "\"'<>`") && !strings.ContainsFunc(s, func(r rune) bool {
		return r < 0x20 || r == 0x7f
	})
}

func logoMIME(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".gif":
		return "image/gif"
	case ".webp":
		return "image/webp"
	case ".ico":
		return "image/x-icon"
	case ".svg":
		return "image/svg+xml" // returned so the caller's switch can produce a useful error
	default:
		return "image/png"
	}
}

// dataURIMediaType returns the lower-cased media type of a data: URI: the text
// between "data:" and the first ';' or ',', with surrounding space removed.
func dataURIMediaType(uri string) string {
	rest := uri[len("data:"):]
	if i := strings.IndexAny(rest, ";,"); i >= 0 {
		rest = rest[:i]
	}
	return strings.ToLower(strings.TrimSpace(rest))
}

// brandBarData feeds the one brand bar every HTML report prints (see
// brandBarTemplate). Logo is a template.URL vetted by logoDataURI; every other
// field is plain text that html/template escapes. ExternalHost is non-empty
// only for an https:// logo.
type brandBarData struct {
	Name         string
	Logo         template.URL
	ExternalHost string
}

// brandBarTemplate is the single definition of the brand bar, appended to the
// html, fleet and wave template sources and executed directly for the
// guest report (brandBarHTML), so the four reports cannot drift apart.
//
// referrerpolicy strips the report's origin from the request an https:// logo
// triggers; loading="lazy" avoids fetching it purely because a renderer scrolled
// past it. Neither stops the load itself — that is inherent to an operator
// choosing a remote logo URL over an embedded file/data: URI — so an https logo
// also gets a visible notice telling whoever opens the report that doing so
// contacts a third-party host, which a self-contained file/data: logo never does.
const brandBarTemplate = `{{define "brandbar"}}{{if or .Name .Logo}}<div class="brandbar">` +
	`{{if .Logo}}<img class="brand-logo" src="{{.Logo}}" alt="{{.Name}}" referrerpolicy="no-referrer" loading="lazy">` +
	`{{if .ExternalHost}}<small class="brand-logo-disclosure" title="Opening this report loads an image from {{.ExternalHost}}.">&#9432; logo loaded from {{.ExternalHost}}</small>{{end}}{{end}}` +
	`{{if .Name}}<span class="brand-name">{{.Name}}</span>{{end}}</div>{{end}}{{end}}`

var brandBarTmpl = template.Must(template.New("brandbar-only").Parse(brandBarTemplate))

// newBrandBar resolves the active brand into brandBarData. A logo that
// logoDataURI rejects (SVG, non-image data: URIs, http:// URLs, unreadable or
// oversized files) is logged to stderr and omitted — a bad logo never prevents
// the report from being generated.
func newBrandBar() brandBarData {
	b := activeBrand()
	d := brandBarData{Name: b.Company}
	if b.Logo == "" {
		return d
	}
	uri, err := logoDataURI(b.Logo)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dsd: logo rejected: %v\n", err)
		return d
	}
	d.Logo = uri
	if uri != "" {
		d.ExternalHost = externalLogoHost(b.Logo)
	}
	return d
}

// brandBarHTML renders the header brand bar for reports built by manual string
// assembly (the guest two-block report). Returns "" when there is nothing to show.
// Output comes from html/template, so company and host are escaped.
func brandBarHTML() string {
	var sb strings.Builder
	if err := brandBarTmpl.ExecuteTemplate(&sb, "brandbar", newBrandBar()); err != nil || sb.Len() == 0 {
		return ""
	}
	sb.WriteString("\n")
	return sb.String()
}

// externalLogoHost returns the host of an https:// logo, or "" for a
// file/data: logo, which never makes a request when the report is opened. A
// non-empty host drives the visible notice that opening the report loads an
// image from that third-party host (revealing the recipient's IP, user-agent
// and open time to whoever controls it).
func externalLogoHost(logo string) string {
	logo = strings.TrimSpace(logo)
	if !strings.HasPrefix(logo, "https://") {
		return ""
	}
	if u, err := url.Parse(logo); err == nil && u.Host != "" {
		return u.Host
	}
	return logo
}
