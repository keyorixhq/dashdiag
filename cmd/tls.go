//go:build linux || darwin

package cmd

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/dashdiag/internal/collectors"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
	"github.com/keyorixhq/dashdiag/internal/source"
)

const (
	tlsLvlERR  = "ERR"
	tlsDateFmt = "2006-01-02"
)

var tlsCmd = &cobra.Command{
	Use:   "tls [path...]",
	Short: "Check TLS certificate expiry on local files and well-known paths",
	Long: `Scan local certificate files for expiry and report certificates
expiring within warning/critical windows.

Auto-detects certificates in common locations:
  /etc/letsencrypt/live/*/cert.pem
  /etc/nginx/ssl/*.{crt,pem}
  /etc/apache2/ssl/*.{crt,pem}
  /etc/ssl/private/*.{crt,pem}
  /etc/pki/tls/certs/*.{crt,pem}
  /etc/pki/rhui/*.crt (RHEL cloud PAYG RHUI client certs)
  ~/.dsd/certs/*.{crt,pem}

Or pass explicit paths:
  dsd tls /etc/nginx/ssl/example.crt /path/to/cert.pem

--endpoint/--endpoints-file connect to hosts YOU name, at the moment you run
this command — that's not the kind of ambient, on-your-behalf network
activity --network/DSD_ALLOW_NETWORK gates, so the flag has no effect here;
those connections happen regardless. DSD_OFFLINE=1 still blocks them, though:
it's a hard "no network calls" override that wins over everything else,
including a target you named yourself.`,
	RunE: runTLS,
}

func init() {
	rootCmd.AddCommand(tlsCmd)
	tlsCmd.Flags().Int("warn-days", 30, "warn when cert expires within N days")
	tlsCmd.Flags().Int("crit-days", 7, "critical when cert expires within N days")
	tlsCmd.Flags().Bool("all", false, "show all certs including healthy ones")
	tlsCmd.Flags().StringArray("endpoint", nil, "remote TLS endpoint to check (host:port)")
	tlsCmd.Flags().String("endpoints-file", "", "file with newline-separated host:port endpoints")
}

type certResult struct {
	Path       string
	Subject    string
	Expiry     time.Time
	DaysLeft   int
	Level      string // OK, WARN, CRIT, ERR
	Err        string
	Remote     bool // true when from a --endpoint / --endpoints-file scan
	SelfSigned bool
	NeedsRoot  bool // an unprivileged run was denied reading a scan dir: re-run as root
	// NotYetValid: NotBefore is in the future, so handshakes fail now although
	// the expiry is far off.
	NotYetValid bool
	NotBefore   time.Time
}

func runTLS(cmd *cobra.Command, args []string) error {
	warnDays, _ := cmd.Flags().GetInt("warn-days")
	critDays, _ := cmd.Flags().GetInt("crit-days")
	showAll, _ := cmd.Flags().GetBool("all")
	endpoints, _ := cmd.Flags().GetStringArray("endpoint")
	endpointsFile, _ := cmd.Flags().GetString("endpoints-file")
	jsonOut, _ := cmd.Flags().GetBool("json")
	plain, _ := cmd.Flags().GetBool("plain")
	outputFmt := ""
	if jsonOut {
		outputFmt = "json"
	}
	mode := output.DetectMode(plain, false, outputFmt)

	// Remote endpoints: --endpoint flags first, then file lines.
	remotes := append([]string{}, endpoints...)
	fileEndpoints, err := readEndpointsFile(endpointsFile)
	if err != nil {
		return err
	}
	remotes = append(remotes, fileEndpoints...)

	// Collect local paths to scan. Only auto-detect when no remote endpoints and
	// no explicit paths were given — otherwise an empty local set is fine.
	paths := args
	var unreadableDirs []string
	if len(paths) == 0 && len(remotes) == 0 {
		paths, unreadableDirs = autoDetectCertPaths()
	}

	if len(paths) == 0 && len(remotes) == 0 && len(unreadableDirs) == 0 {
		if jsonOut {
			return outputJSON(os.Stdout, buildTLSInfo(nil, nil, warnDays))
		}
		fmt.Println("no certificates found — pass paths explicitly or configure ~/.dsd/certs/")
		return nil
	}

	// Scan local paths.
	results := unreadableDirResults(unreadableDirs, tlsEuid())
	for _, p := range paths {
		res := scanCertFile(p, warnDays, critDays)
		results = append(results, res...)
	}

	// Scan remote endpoints (leaf cert only, matching the local one-line-per-file form).
	results = append(results, scanRemoteEndpoints(remotes, warnDays, critDays)...)

	if jsonOut {
		return outputJSON(os.Stdout, buildTLSInfo(results, remotes, warnDays))
	}

	if len(results) == 0 {
		fmt.Println("no certificates found in scanned paths or endpoints")
		return nil
	}

	renderTLSResults(results, showAll, mode)
	return nil
}

// tlsResultOrder ranks a cert result's severity for sorting: CRIT first, then
// WARN, then OK, then ERR.
var tlsResultOrder = map[string]int{"CRIT": 0, "WARN": 1, "OK": 2, tlsLvlERR: 3}

// certResultLess orders two results by severity, then by soonest expiry —
// pulled out of renderTLSResults so the comparator is directly testable
// without going anywhere near that function's os.Exit calls.
func certResultLess(a, b certResult) bool {
	if tlsResultOrder[a.Level] != tlsResultOrder[b.Level] {
		return tlsResultOrder[a.Level] < tlsResultOrder[b.Level]
	}
	return a.DaysLeft < b.DaysLeft
}

// countTLSLevels tallies results by Level — pulled out of renderTLSResults so
// the counting logic is directly testable without going anywhere near that
// function's os.Exit calls.
func countTLSLevels(results []certResult) (crits, warns, oks, errs int) {
	for _, r := range results {
		switch r.Level {
		case "CRIT":
			crits++
		case "WARN":
			warns++
		case "OK":
			oks++
		case tlsLvlERR:
			errs++
		}
	}
	return crits, warns, oks, errs
}

// countTLSNeedsRoot is how many ERR results are a root-only scan directory seen
// by a non-root run (certResult.NeedsRoot). They are shown as skipped and do
// not raise the exit code; every other ERR still does.
func countTLSNeedsRoot(results []certResult) int {
	n := 0
	for _, r := range results {
		if r.Level == tlsLvlERR && r.NeedsRoot {
			n++
		}
	}
	return n
}

// tlsSkipLine is the visible skip line for n root-only scan targets.
func tlsSkipLine(n int) string {
	if n == 1 {
		return "needs root: 1 check skipped — re-run with sudo"
	}
	return fmt.Sprintf("needs root: %d checks skipped — re-run with sudo", n)
}

// renderTLSResults sorts, prints, and summarizes scan results. It calls
// os.Exit(2) when any cert is CRIT and os.Exit(1) when any is WARN — matching
// the original dsd tls exit-code contract.
func renderTLSResults(results []certResult, showAll bool, mode output.OutputMode) {
	sort.Slice(results, func(i, j int) bool { return certResultLess(results[i], results[j]) })

	sep := strings.Repeat("─", 60)
	fmt.Printf("\n%s\n", sep)
	fmt.Printf("TLS certificate health — %d certificate(s) found\n", len(results))
	fmt.Printf("%s\n\n", sep)

	crits, warns, oks, errs := countTLSLevels(results)
	skipped := countTLSNeedsRoot(results)
	errs -= skipped
	for _, r := range results {
		if !showAll && r.Level == "OK" {
			continue
		}
		printCertResult(r, mode)
	}

	// Summary. An ERR (unreachable endpoint / unreadable cert) is a cert we could
	// NOT check — it must never be summarized as "healthy" or exit 0, or a monitor
	// reads a host it never reached as fine (false-OK).
	fmt.Printf("%s\n", sep)
	errPart := ""
	if errs > 0 {
		errPart = fmt.Sprintf("  %s %d ERR", asciiOr(secLvlFail, "❌ ", mode), errs)
	}
	okPart := fmt.Sprintf("%s %d OK", asciiOr("ok", "✅ ", mode), oks)
	if skipped > 0 {
		fmt.Printf("%s %s\n", asciiOr("info", "ℹ️  ", mode), tlsSkipLine(skipped))
	}
	if crits > 0 {
		fmt.Printf("%s %d CRIT  %s %d WARN%s  %s\n",
			asciiOr(secLvlFail, "❌ ", mode), crits, asciiOr("warn", netIconWarn, mode), warns, errPart, okPart)
		os.Exit(2)
	}
	if warns > 0 || errs > 0 {
		fmt.Printf("%s %d WARN%s  %s\n",
			asciiOr("warn", netIconWarn, mode), warns, errPart, okPart)
		os.Exit(1)
	}
	if skipped > 0 {
		fmt.Printf("%s No findings in %d certificate(s); %d scan target(s) not read\n", asciiOr("ok", "✅ ", mode), oks, skipped)
	} else {
		fmt.Printf("%s All %d certificate(s) healthy\n", asciiOr("ok", "✅ ", mode), oks)
	}
	if !showAll {
		fmt.Println("    (use --all to show individual certs)")
	}
}

// printCertResult prints a single cert/endpoint result block.
func printCertResult(r certResult, mode output.OutputMode) {
	icon := levelIcon(r.Level, mode)
	tag := ""
	if r.Remote {
		tag = "  [remote]"
	}
	if r.SelfSigned {
		tag += "  [self-signed]"
	}
	fmt.Printf("%s  %s%s\n", icon, r.Path, tag)
	if r.Err != "" {
		fmt.Printf("   error: %s\n", output.SanitizeControl(r.Err))
		return
	}
	// Subject CN is attacker-controlled — whoever generated the certificate
	// (or a MITM presenting one) chooses this string, and it must not carry
	// raw control bytes to the terminal.
	fmt.Printf("   Subject:  %s\n", output.SanitizeControl(r.Subject))
	fmt.Printf("   Expires:  %s", r.Expiry.Format(tlsDateFmt))
	if r.DaysLeft <= 0 {
		fmt.Printf(" (EXPIRED %d days ago)\n", -r.DaysLeft)
	} else {
		fmt.Printf(" (%d days)\n", r.DaysLeft)
	}
	if r.NotYetValid {
		fmt.Printf("   NOT YET VALID: valid from %s (handshakes fail until then)\n", r.NotBefore.Format(tlsDateFmt))
	}
	fmt.Println()
}

func scanCertFile(path string, warnDays, critDays int) []certResult {
	data, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- user-provided or auto-detected paths
	if err != nil {
		return []certResult{{Path: path, Level: tlsLvlERR, Err: err.Error()}}
	}

	var results []certResult // one per certificate, in file order
	var certs []*x509.Certificate
	var errs []certResult      // always reported
	var laterErrs []certResult // unparsable certificates after the first readable one
	now := time.Now()
	sawAnyPEMBlock := false
	rest := data

	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		sawAnyPEMBlock = true
		if block.Type != "CERTIFICATE" && block.Type != pemTrustedCertificate {
			continue
		}
		der := block.Bytes
		if block.Type == pemTrustedCertificate {
			der = trustedCertificateDER(der)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			e := certResult{Path: path, Level: tlsLvlERR, Err: fmt.Sprintf("parse error: %v", err)}
			if len(certs) == 0 {
				errs = append(errs, e)
			} else {
				laterErrs = append(laterErrs, e)
			}
			continue
		}

		daysLeft := int(cert.NotAfter.Sub(now).Hours() / 24)
		level := "OK"
		switch {
		case daysLeft <= critDays:
			level = "CRIT"
		case daysLeft <= warnDays:
			level = "WARN"
		}
		// A certificate that is not valid yet fails every handshake now, like an
		// expired one; `dsd health` reports it CRIT as well.
		notYet := now.Before(cert.NotBefore)
		if notYet {
			level = "CRIT"
		}

		subject := cert.Subject.CommonName
		if subject == "" {
			subject = cert.Subject.String()
		}

		certs = append(certs, cert)
		results = append(results, certResult{
			Path:        path,
			Subject:     subject,
			Expiry:      cert.NotAfter,
			DaysLeft:    daysLeft,
			Level:       level,
			NotYetValid: notYet,
			NotBefore:   cert.NotBefore,
		})
	}

	// A PEM block that was started but cannot be decoded (a certificate cut off
	// after a key, say) is a certificate that could not be checked: ERR, never
	// silence. pem.Decode hands back in rest what it could not use.
	if bytes.Contains(rest, []byte("-----BEGIN ")) {
		errs = append(errs, certResult{
			Path:  path,
			Level: tlsLvlERR,
			Err:   "truncated or malformed PEM block (BEGIN without a matching END, or undecodable data)",
		})
	}

	if len(results) == 0 && len(errs) == 0 {
		if !sawAnyPEMBlock {
			// cmd-13-01: not valid PEM at all — truncated, corrupted, empty, or
			// DER-encoded. Must not vanish silently like the benign key-file
			// case below: a cert path that was scanned but couldn't be verified
			// has to force ERR (and the non-zero exit code that follows), not
			// disappear from the report as if there was nothing to check.
			return []certResult{{Path: path, Level: tlsLvlERR, Err: "no PEM data found (not a valid PEM-encoded file)"}}
		}
		// A PEM block was found but none had Type == CERTIFICATE — likely a key
		// file. Skip silently.
		return nil
	}
	if len(results) == 0 {
		return errs
	}
	r, complete := worstOfChain(certs, results)
	if !complete {
		// The missing issuer may be the certificate that could not be parsed.
		errs = append(errs, laterErrs...)
	}
	return append(errs, r)
}

// worstOfChain gives the one line a file gets for its certificates: the worst
// one in the chain of the first certificate, so an expired intermediate in a
// fullchain is seen but an expired root in a CA bundle (ca-bundle.crt) is not.
// When it is not the first certificate it is named by its position. complete is
// passed on from certFileChain.
func worstOfChain(certs []*x509.Certificate, results []certResult) (r certResult, complete bool) {
	chain, complete := certFileChain(certs, results)
	worst := 0
	for _, i := range chain {
		if certResultLess(results[i], results[worst]) {
			worst = i
		}
	}
	r = results[worst]
	if worst > 0 {
		r.Subject = fmt.Sprintf("%s (certificate %d of %d in the file)", r.Subject, worst+1, len(results))
	}
	return r, complete
}

// certFileChain returns the positions of the certificates to judge: the first
// one in the file and, from there, each issuer found anywhere in the file.
// Other certificates (a CA bundle holds many unrelated roots) do not count. A
// self-issued root above the first certificate is left out: clients use their own
// trust store, not the copy a server sends, so its dates do not matter. When
// several certificates fit (a cross-signed or renewed issuer) the healthiest is
// used, as a client needs only one valid path. complete is false when an issuer
// is missing from the file. results[i] is the verdict of certs[i].
func certFileChain(certs []*x509.Certificate, results []certResult) (chain []int, complete bool) {
	chain = []int{0}
	seen := map[int]bool{0: true}
	for cur := certs[0]; ; {
		if bytes.Equal(cur.RawIssuer, cur.RawSubject) {
			return chain, true
		}
		next := -1
		for i, c := range certs {
			if seen[i] || !bytes.Equal(c.RawSubject, cur.RawIssuer) || !signedBy(cur, c) {
				continue
			}
			if bytes.Equal(c.RawIssuer, c.RawSubject) {
				return chain, true
			}
			if next < 0 || certResultLess(results[next], results[i]) {
				next = i
			}
		}
		if next < 0 {
			return chain, false
		}
		seen[next] = true
		chain = append(chain, next)
		cur = certs[next]
	}
}

// signedBy reports whether issuer's key signed cert. A signature algorithm that
// Go no longer verifies (SHA-1, MD5) counts as a match: the names already agree
// and leaving the issuer out would hide its expiry.
func signedBy(cert, issuer *x509.Certificate) bool {
	err := issuer.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature)
	var insecure x509.InsecureAlgorithmError
	return err == nil || errors.As(err, &insecure) || errors.Is(err, x509.ErrUnsupportedAlgorithm)
}

// pemTrustedCertificate is the OpenSSL "TRUSTED CERTIFICATE" label: a DER
// certificate followed by trust settings.
const pemTrustedCertificate = "TRUSTED CERTIFICATE"

// trustedCertificateDER returns the certificate at the start of an OpenSSL
// trusted-certificate block, without the trust data after it. When the block
// cannot be split it is returned unchanged and ParseCertificate reports why.
func trustedCertificateDER(b []byte) []byte {
	var first asn1.RawValue
	if _, err := asn1.Unmarshal(b, &first); err != nil {
		return b
	}
	return first.FullBytes
}

// tlsAutoDetectPatterns lists the common certificate locations, plus the
// user-configured ~/.dsd/certs directory.
func tlsAutoDetectPatterns() []string {
	patterns := []string{
		"/etc/letsencrypt/live/*/cert.pem",
		"/etc/letsencrypt/live/*/fullchain.pem",
		"/etc/nginx/ssl/*.crt",
		"/etc/nginx/ssl/*.pem",
		"/etc/nginx/*.crt",
		"/etc/apache2/ssl/*.crt",
		"/etc/apache2/ssl/*.pem",
		"/etc/ssl/private/*.crt",
		"/etc/ssl/private/*.pem",
		"/etc/pki/tls/certs/*.crt",
		"/etc/pki/tls/private/*.crt",
		"/etc/pki/rhui/*.crt",         // RHEL cloud PAYG (RHUI) CA chain
		"/etc/pki/rhui/product/*.crt", // RHUI client certs (mTLS to CDS mirrors)
	}

	// User-configured cert dir
	home, _ := os.UserHomeDir()
	if home != "" {
		patterns = append(patterns,
			filepath.Join(home, ".dsd", "certs", "*.crt"),
			filepath.Join(home, ".dsd", "certs", "*.pem"),
		)
	}

	return patterns
}

// autoDetectCertPaths finds certificates in common locations. unreadable lists
// the pattern directories that exist but could not be read (permission denied,
// e.g. a root-only /etc/letsencrypt/live): they must surface as a failed check,
// never collapse into "no certificates found".
func autoDetectCertPaths() (paths, unreadable []string) {
	return detectCertPaths(tlsAutoDetectSource, tlsAutoDetectPatternsFn())
}

// Seams so tests can scan a hermetic set instead of the host's /etc layout
// (a root-only /etc/ssl/private on the CI runner is now, correctly, an ERR).
var (
	tlsAutoDetectSource     source.Source = source.Live{}
	tlsAutoDetectPatternsFn               = tlsAutoDetectPatterns
)

func detectCertPaths(src source.Source, patterns []string) (paths, unreadable []string) {
	seen := make(map[string]bool)
	seenDir := make(map[string]bool)
	for _, pattern := range patterns {
		matches, dirUnreadable, _ := source.GlobChecked(src, pattern)
		if dirUnreadable {
			if dir := source.GlobParentDir(pattern); !seenDir[dir] {
				seenDir[dir] = true
				unreadable = append(unreadable, dir)
			}
		}
		for _, m := range matches {
			if !seen[m] {
				seen[m] = true
				paths = append(paths, m)
			}
		}
	}
	return paths, unreadable
}

// tlsEuid is a seam so tests can run as root or non-root without sudo.
var tlsEuid = os.Geteuid

// unreadableDirResults turns unreadable scan directories into ERR results so
// they reach Uncheckable in --json and the ERR count in text mode. Following
// the NeedsRoot convention, a permission-denied dir seen by a non-root run is
// "needs root ... (re-run with sudo)"; as root an unreadable dir stays a plain
// error, since sudo cannot help.
func unreadableDirResults(dirs []string, euid int) []certResult {
	out := make([]certResult, 0, len(dirs))
	for _, d := range dirs {
		r := certResult{Path: d, Level: tlsLvlERR, Err: "could not read " + d}
		if euid != 0 {
			r.Err = "needs root: could not read " + d + " (re-run with sudo)"
			r.NeedsRoot = true
		}
		out = append(out, r)
	}
	return out
}

func levelIcon(level string, mode output.OutputMode) string {
	switch level {
	case "CRIT":
		return asciiOr(secLvlFail, "❌", mode)
	case "WARN":
		return asciiOr("warn", netIconWarn, mode)
	case "OK":
		return asciiOr("ok", "✅", mode)
	default:
		return asciiOr("info", "ℹ️ ", mode)
	}
}

// readEndpointsFile reads newline-separated host:port endpoints from path.
// Blank lines and lines starting with '#' are skipped. An empty path means no
// file was asked for (nil, nil). A file that cannot be read, or that names no
// endpoint, is an error: scanning the local certificate paths instead would
// report a host the operator never listed as healthy.
func readEndpointsFile(path string) ([]string, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- operator-supplied path
	if err != nil {
		return nil, fmt.Errorf("reading --endpoints-file: %w", err)
	}
	var out []string
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--endpoints-file %q lists no endpoints (expected host:port lines)", path)
	}
	return out, nil
}

// remoteChainResult judges the certificates the endpoint presented and returns
// the worst one, named by its position when it is not the leaf. A self-signed
// root sent after the leaf is left out, as in certFileChain, so a local fullchain
// and the endpoint that serves it agree.
func remoteChainResult(ep string, certs []models.CertInfo, warnDays, critDays int) certResult {
	var worst certResult
	for i, c := range certs {
		if i > 0 && c.IsSelfSigned {
			continue
		}
		level := "OK"
		switch {
		case c.ExpiresIn <= critDays:
			level = "CRIT"
		case c.ExpiresIn <= warnDays:
			level = "WARN"
		}
		expiry, _ := time.Parse(tlsDateFmt, c.NotAfter)
		subject := c.Subject
		if i > 0 {
			subject = fmt.Sprintf("%s (certificate %d of %d presented)", subject, i+1, len(certs))
		}
		r := certResult{
			Path:       ep,
			Subject:    subject,
			Expiry:     expiry,
			DaysLeft:   c.ExpiresIn,
			Level:      level,
			Remote:     true,
			SelfSigned: c.IsSelfSigned && i == 0,
		}
		if i == 0 || certResultLess(r, worst) {
			worst = r
		}
	}
	return worst
}

// scanRemoteEndpoints dials each endpoint, reads the presented certificate
// chain, and converts it to a certResult using the same warn/crit day thresholds as local
// certs. A dial/handshake failure becomes an ERR result so the user still sees it.
func scanRemoteEndpoints(remotes []string, warnDays, critDays int) []certResult {
	if len(remotes) == 0 {
		return nil
	}
	ctx := context.Background()
	var out []certResult
	for _, ep := range remotes {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			continue
		}
		certs, err := collectors.CheckRemoteEndpoint(ctx, ep)
		if err != nil || len(certs) == 0 {
			msg := "no certificates returned"
			if err != nil {
				msg = err.Error()
			}
			out = append(out, certResult{Path: ep, Level: tlsLvlERR, Err: msg, Remote: true})
			continue
		}
		out = append(out, remoteChainResult(ep, certs, warnDays, critDays))
	}
	return out
}

// buildTLSInfo assembles a models.TLSInfo (for --json output) from scan results.
func buildTLSInfo(results []certResult, remotes []string, warnDays int) *models.TLSInfo {
	ti := &models.TLSInfo{RemoteEndpoints: remotes}
	notYet := 0
	for _, r := range results {
		if r.Err != "" {
			// A cert we could NOT check (unreachable endpoint, unreadable file).
			// Record it instead of dropping it — otherwise --json shows 0 expired /
			// 0 expiring and a monitor reads an unreachable host as healthy.
			ti.Uncheckable = append(ti.Uncheckable, models.TLSUncheckable{Path: r.Path, Error: r.Err, NeedsRoot: r.NeedsRoot})
			continue
		}
		ci := models.CertInfo{
			Path:         r.Path,
			Subject:      r.Subject,
			ExpiresIn:    r.DaysLeft,
			IsSelfSigned: r.SelfSigned,
		}
		if !r.Expiry.IsZero() {
			ci.NotAfter = r.Expiry.Format(tlsDateFmt)
		}
		ci.NotYetValid = r.NotYetValid
		ti.Certs = append(ti.Certs, ci)
		if r.NotYetValid {
			notYet++
		}
		if r.DaysLeft < 0 {
			ti.Expired++
		} else if r.DaysLeft <= warnDays {
			ti.Expiring++
		}
	}
	// Explicit verdict so --json consumers don't infer health from counts alone.
	// A root-only directory seen by a non-root run stays listed in uncheckable[]
	// (needs_root) but does not by itself raise the status; any other
	// uncheckable entry does.
	skipped := 0
	for _, u := range ti.Uncheckable {
		if u.NeedsRoot {
			skipped++
		}
	}
	other := len(ti.Uncheckable) - skipped
	switch {
	case ti.Expired > 0 || notYet > 0:
		ti.Status = "critical"
	case ti.Expiring > 0 || other > 0:
		ti.Status = "warning"
	default:
		ti.Status = "ok"
	}
	switch {
	case notYet > 0 && ti.Expired == 0:
		ti.StatusReason = fmt.Sprintf("%d certificate(s) not yet valid (NotBefore is in the future)", notYet)
	case other > 0:
		ti.StatusReason = fmt.Sprintf("%d certificate(s)/endpoint(s) could not be checked", len(ti.Uncheckable))
	case skipped > 0:
		ti.StatusReason = tlsSkipLine(skipped)
	}
	return ti
}
