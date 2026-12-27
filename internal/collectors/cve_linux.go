//go:build linux

package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/keyorixhq/dashdiag/internal/cvedata"
	"github.com/keyorixhq/dashdiag/internal/debug"
	"github.com/keyorixhq/dashdiag/internal/models"
)

const (
	flagSecurity      = "--security"
	flagQuiet         = "--quiet"
	cmdAptGet         = "apt-get"
	cmdUpdateinfo     = "updateinfo"
	cmdZypper         = "zypper"
	tdnfUpdateIDLabel = "Update ID :"
	cmdArchAudit      = "arch-audit"
	fixPacmanSyu      = "pacman -Syu"
	fixTDNFSecurity   = "tdnf update --security"
	etcOSRelease      = "/etc/os-release"
	fixAptGetUpgrade  = "apt-get upgrade"
	fixDNFSecurity    = "dnf upgrade --security"
	fixZypperSecurity = "zypper patch --category security"
	archAuditFailed   = "arch-audit failed: "
	archLinuxCVEURL   = "https://security.archlinux.org/"
)

// cveIDStrictPattern validates a caller-supplied CVE identifier end to end
// (CVE-YYYY-NNNN, four or more sequence digits), not merely its prefix.
// Anchored, unlike cveIDPattern (cve_kev.go), which is deliberately
// unanchored for extracting CVE mentions out of free-form advisory text.
// A caller-supplied ID that fails this check is rejected outright rather
// than being echoed into CVEResult.CVE — it is then concatenated unescaped
// into fallback advisory URLs, passed as an argv element to package-manager
// tools, and printed to the terminal by `dsd cve`, so anything past the
// literal CVE- prefix must be exactly a year and a sequence number.
var cveIDStrictPattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// CheckCVE queries the system package manager to determine if a CVE
// is affecting the current system. Supports zypper, dnf (4+5), and apt.
// Falls back to OVAL file auto-discovery when package manager has stale metadata.
func CheckCVE(ctx context.Context, cveID string) *models.CVEResult {
	cveID = strings.TrimSpace(strings.ToUpper(cveID))
	if !cveIDStrictPattern.MatchString(cveID) {
		// Do not echo the rejected input back into CVEResult.CVE — it failed
		// validation precisely because it may carry more than a CVE ID
		// (arbitrary/control-character text), and that field is later
		// printed to the terminal and concatenated into advisory URLs.
		return &models.CVEResult{
			Status:       models.CVEUnknown,
			StatusReason: "invalid CVE ID format — expected CVE-YYYY-NNNNN",
		}
	}

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	// Try live package manager first
	var result *models.CVEResult
	switch {
	case hasCmd(cmdZypper):
		result = checkCVEZypper(ctx, cveID)
	case hasCmd("dnf"):
		result = checkCVEDNF(ctx, cveID)
	case hasCmd(cmdAptGet):
		result = checkCVEApt(ctx, cveID)
	case hasCmd("pacman"):
		result = checkCVEPacman(ctx, cveID)
	case hasCmd("tdnf"):
		result = checkCVETDNF(ctx, cveID)
	default:
		result = &models.CVEResult{
			CVE:          cveID,
			Status:       models.CVEUnknown,
			StatusReason: "no supported package manager found (zypper/dnf/apt/pacman)",
		}
	}

	// If package manager is definitive (VULNERABLE or PATCHED) — done.
	// If NOT_AFFECTED or UNKNOWN — repo metadata may be stale.
	// Try OVAL sidecar file, then pre-converted snapshot as fallbacks.
	if result.Status == models.CVENotAffected || result.Status == models.CVEUnknown {
		if ovalResult := tryOVALFallback(ctx, cveID); ovalResult != nil {
			return ovalResult
		}
		if snapResult := trySnapshotFallback(ctx, cveID); snapResult != nil {
			return snapResult
		}
	}

	// Enrich with CVSS score and per-product fix state from Red Hat Security API.
	// Best-effort, 5s timeout, silent on failure. Only runs on RH-family distros.
	cvedata.EnrichFromRHAPI(ctx, cveID, result)

	// Enrich with CISA KEV status — actively-exploited CVEs warrant CRIT regardless
	// of CVSS. No-op when no KEV sidecar file is present (air-gapped friendly).
	if cat, err := cvedata.LoadKEVFromStandardPaths(); err == nil {
		annotateCVEResultWithKEV(cat, result)
	}

	return result
}

// hasCmd returns true when the given command is in PATH.
func hasCmd(name string) bool {
	_, err := lookPath(name)
	return err == nil
}

// tryOVALFallback looks for an OVAL sidecar file and checks the CVE against it.
// Returns nil when no OVAL file is found.
func tryOVALFallback(ctx context.Context, cveID string) *models.CVEResult {
	// Detect distro ID from /etc/os-release
	distroID := readDistroID()

	// Try OVAL file from standard paths
	ovalPath := cvedata.FindOVALFile(distroID)
	if ovalPath == "" {
		return nil
	}

	ovalResult, err := cvedata.CheckCVEFromOVAL(ctx, ovalPath, cveID)
	if err != nil || !ovalResult.Found {
		return nil
	}

	// Convert OVALResult to CVEResult
	r := &models.CVEResult{
		CVE:            cveID,
		PackageManager: "oval:" + ovalPath,
		StatusReason:   "from OVAL sidecar: " + ovalPath,
	}
	if len(ovalResult.Packages) > 0 {
		r.Status = models.CVEVulnerable
		r.FixCommand = fixCommand()
		for _, p := range ovalResult.Packages {
			r.AffectedPackages = append(r.AffectedPackages, models.CVEPackage{
				Name:    p.Name,
				Version: p.Installed,
				FixedIn: p.FixedIn,
			})
		}
	} else {
		r.Status = models.CVENotAffected
		r.StatusReason = "OVAL: no vulnerable packages installed"
	}
	return r
}

func readDistroID() string {
	return ReadDistroID()
}

// ReadDistroID returns the distro ID from etcOSRelease (e.g. "rhel", "ubuntu").
// Exported for use by cmd layer.
func ReadDistroID() string {
	data, err := readFile(etcOSRelease)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "ID=") {
			return strings.Trim(strings.TrimPrefix(line, "ID="), `"`)
		}
	}
	return ""
}

func fixCommand() string {
	switch {
	case hasCmd(cmdZypper):
		return fixZypperSecurity
	case hasCmd("dnf"):
		return fixDNFSecurity
	case hasCmd(cmdAptGet):
		return fixAptGetUpgrade
	case hasCmd("pacman"):
		return fixPacmanSyu
	case hasCmd("tdnf"):
		return fixTDNFSecurity
	}
	return ""
}

// checkCVEZypper uses `zypper lp --cve CVE-XXXX` (SLES/openSUSE).
// Exit 0 + output = patches available; "No patch" in output = not affected.
func checkCVEZypper(ctx context.Context, cveID string) *models.CVEResult {
	result := &models.CVEResult{CVE: cveID, PackageManager: cmdZypper}

	// runCmdOutput, not runCmd: `zypper lp` EXITS NON-ZERO when patches are applicable
	// (ZYPPER_EXIT_INF_*_UPDATE_NEEDED), writing the patch table to stdout — runCmd
	// would discard that on the non-zero exit, so a genuinely-VULNERABLE system read as
	// CVEUnknown ("zypper lp failed") instead of CVEVulnerable. Same exit-code-carries-
	// findings reason collectZypper / pkgIntegrityZypper use combined output. A real
	// failure (lock/permission) still arrives as err WITH empty stdout → handled below.
	out, err := runCmdOutput(ctx, "zypper", zypperNoRefresh, "--non-interactive", "--no-color",
		"lp", "--cve="+cveID)

	// A "needed" security row is a finding whatever else zypper printed.
	pkgs := zypperNeededSecurityRows(out)

	// "No patch" or "no updates found" = not affected / already patched. Only a
	// message line counts: a patch-table row (it has a "|") whose summary happens
	// to say "no patch ..." is a row, not zypper's own verdict.
	if len(pkgs) == 0 && zypperSaysNoPatches(out) {
		result.Status = models.CVENotAffected
		result.StatusReason = "no patches found for this CVE on this system"
		return result
	}

	if err != nil && len(out) == 0 {
		result.Status = models.CVEUnknown
		result.StatusReason = "zypper lp failed: " + err.Error()
		result.FallbackURL = "https://www.suse.com/security/cve/" + cveID + "/"
		return result
	}

	// internal-collectors-07-03: the only failure guard above is err+empty
	// output — a non-zero exit with SOME non-empty, non-matching stdout (a
	// repo/lock/service warning) fell straight into the parse loop, found no
	// "needed" rows, and returned a confident CVEPatched. Mirror
	// scanAllZypper's hardening: an error with no pipe-delimited table row at
	// all is a genuine failure, never a silent "already patched".
	if err != nil && !strings.Contains(out, "|") {
		result.Status = models.CVEUnknown
		result.StatusReason = "zypper lp failed: " + err.Error()
		result.FallbackURL = "https://www.suse.com/security/cve/" + cveID + "/"
		return result
	}

	if len(pkgs) > 0 {
		result.Status = models.CVEVulnerable
		result.AffectedPackages = pkgs
		result.FixCommand = "zypper patch --cve " + cveID
		result.FixAdvisory = pkgs[0].Advisory
	} else {
		// Output present but no "needed" patches = already patched
		result.Status = models.CVEPatched
		result.StatusReason = "patches for this CVE are already applied"
	}
	return result
}

// zypperNeededSecurityRows parses the `zypper lp` patch table
// (Repository | Name | Category | Severity | Interactive | Status | Summary) and
// returns one entry per security patch whose status is "needed".
func zypperNeededSecurityRows(out string) []models.CVEPackage {
	var pkgs []models.CVEPackage
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Split(line, "|")
		if len(fields) < 6 {
			continue
		}
		// Category is its own column: a "security" in the summary of a
		// recommended/optional patch must not make the row a security row.
		if strings.TrimSpace(strings.ToLower(fields[2])) != "security" ||
			strings.TrimSpace(strings.ToLower(fields[5])) != "needed" {
			continue
		}
		pkgs = append(pkgs, models.CVEPackage{
			Advisory: strings.TrimSpace(fields[1]),
			Severity: strings.TrimSpace(fields[3]),
		})
	}
	return pkgs
}

// zypperSaysNoPatches reports whether zypper's own "nothing to do" message is in
// out: a line without a table separator that says no patch / no updates found /
// nothing to do.
func zypperSaysNoPatches(out string) bool {
	for _, line := range strings.Split(strings.ToLower(out), "\n") {
		if strings.Contains(line, "|") {
			continue
		}
		if strings.Contains(line, "no patch") ||
			strings.Contains(line, "no updates found") ||
			strings.Contains(line, "nothing to do") {
			return true
		}
	}
	return false
}

// dnfAdvisoryBody removes the blank lines and the "Last metadata expiration
// check" banner from dnf output and reports whether an advisory record header
// (Name / Advisory ID / Update ID, followed by a colon) is among what is left.
func dnfAdvisoryBody(out string) (string, bool) {
	var kept []string
	hasAdvisory := false
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		lower := strings.ToLower(line)
		if line == "" || strings.HasPrefix(lower, "last metadata expiration check") {
			continue
		}
		kept = append(kept, raw)
		for _, label := range []string{"name", "advisory id", "update id"} {
			if rest, ok := strings.CutPrefix(lower, label); ok && strings.HasPrefix(strings.TrimSpace(rest), ":") {
				hasAdvisory = true
			}
		}
	}
	return strings.Join(kept, "\n"), hasAdvisory
}

// checkCVEDNF uses dnf updateinfo / dnf advisory (RHEL/Rocky/Fedora).
func checkCVEDNF(ctx context.Context, cveID string) *models.CVEResult {
	result := &models.CVEResult{CVE: cveID, PackageManager: "dnf"}

	// Try DNF5 syntax first (Fedora 41+), fall back to DNF4. --cacheonly means
	// this only ever reads dnf's existing local cache — never refreshes
	// metadata or touches the network.
	out, err := runCmd(ctx, "dnf", dnfCacheOnly, "advisory", "info", "--cve", cveID, flagQuiet)
	if err != nil {
		out, err = runCmd(ctx, "dnf", dnfCacheOnly, cmdUpdateinfo, "info", "--cve", cveID, flagQuiet)
	}

	if err != nil && len(out) == 0 {
		result.Status = models.CVEUnknown
		result.StatusReason = "could not check: no cached dnf metadata available (dnf --cacheonly) — run 'dnf makecache' manually as root, then retry"
		result.FallbackURL = "https://access.redhat.com/security/cve/" + cveID
		return result
	}

	// dnf prints its "Last metadata expiration check" banner before any command
	// result, so it says nothing about the CVE: drop it first. What is left being
	// empty is the same "no advisory in the cached metadata" as empty output.
	out, hasAdvisory := dnfAdvisoryBody(out)
	lower := strings.ToLower(out)

	// "No advisory" or empty output = not in scope. The phrases are dnf's own
	// message, so they only count when no advisory record is present: an advisory
	// whose description says "no match" is still an advisory.
	if out == "" || (!hasAdvisory &&
		(strings.Contains(lower, "no advisory") || strings.Contains(lower, "no match"))) {
		result.Status = models.CVENotAffected
		result.StatusReason = "no advisory found for this CVE"
		return result
	}

	// Look for packages listed as needing update
	var pkgs []models.CVEPackage
	var currentAdvisory, currentSeverity string

	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		lower := strings.ToLower(line)

		if strings.HasPrefix(lower, "advisory id") || strings.HasPrefix(lower, "name") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				currentAdvisory = strings.TrimSpace(parts[1])
			}
		}
		if strings.HasPrefix(lower, "severity") || strings.HasPrefix(lower, "type") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				currentSeverity = strings.TrimSpace(parts[1])
			}
		}
		// Package lines in dnf advisory output: "  package-name-version.arch".
		// Check the untrimmed line for leading whitespace — line is already
		// trimmed above, so the prefix check must run against raw instead, or
		// it can never match (dead code that silently left AffectedPackages
		// empty on every advisory, papered over by the len(out)>50 fallback
		// below still landing on the correct Vulnerable/Patched verdict).
		if strings.HasPrefix(raw, "  ") && strings.Contains(line, ".") &&
			!strings.Contains(line, ":") {
			pkgName := line
			if pkgName != "" && !strings.HasPrefix(strings.ToLower(pkgName), "update") {
				pkgs = append(pkgs, models.CVEPackage{
					Name:     pkgName,
					Advisory: currentAdvisory,
					Severity: currentSeverity,
				})
			}
		}
	}

	if len(pkgs) > 0 || len(out) > 50 {
		result.Status = models.CVEVulnerable
		result.AffectedPackages = pkgs
		result.FixAdvisory = currentAdvisory
		result.FixCommand = "dnf upgrade --cve " + cveID
	} else {
		result.Status = models.CVEPatched
		result.StatusReason = "advisory found but no pending updates"
	}
	return result
}

// checkCVEApt handles Ubuntu/Debian. apt itself doesn't have a direct CVE flag;
// we use `apt-cache policy` + security tracker heuristics.
func checkCVEApt(ctx context.Context, cveID string) *models.CVEResult {
	result := &models.CVEResult{CVE: cveID, PackageManager: "apt"}

	// Try apt-get changelog approach or debsecan if available
	if _, err := lookPath("debsecan"); err == nil {
		return checkCVEDebsecan(ctx, cveID, result)
	}

	// Fall back to checking if security updates are pending
	// and linking to the Debian/Ubuntu tracker
	result.Status = models.CVEUnknown
	result.StatusReason = "apt does not support direct CVE queries — install 'debsecan' for Debian, or check tracker"

	// Detect distro for appropriate tracker URL
	if isUbuntu() {
		result.FallbackURL = "https://ubuntu.com/security/CVE/" + strings.ToLower(cveID)
	} else if isKali() {
		result.FallbackURL = "https://security-tracker.debian.org/tracker/" + cveID
		result.StatusReason = "apt does not support direct CVE queries — Kali uses Debian tracker"
	} else {
		result.FallbackURL = "https://security-tracker.debian.org/tracker/" + cveID
	}
	return result
}

// checkCVEDebsecan uses debsecan (Debian Security Analyzer) when available.
func checkCVEDebsecan(ctx context.Context, cveID string, result *models.CVEResult) *models.CVEResult {
	// debsecan has no per-CVE option (`--cve` is rejected: "no such option", exit 2,
	// verified on Debian 13), so list every finding for the host (`--format simple`:
	// one "CVE-ID package" row each; suite is auto-detected) and filter for cveID.
	// Run via the Source directly (not runCmdOutput) to keep stderr for an accurate
	// failure reason; stdout is kept even on a non-zero exit.
	res, err := curSource().Run(ctx, "debsecan", "--format", "simple")
	out := string(res.Stdout)
	if err == nil && res.ExitCode != 0 {
		err = &cmdError{name: "debsecan", code: res.ExitCode}
	}

	var pkgs []models.CVEPackage
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], cveID) || seen[fields[1]] {
			continue
		}
		seen[fields[1]] = true
		pkgs = append(pkgs, models.CVEPackage{Name: fields[1]})
	}

	switch {
	case len(pkgs) > 0:
		result.Status = models.CVEVulnerable
		result.AffectedPackages = pkgs
		result.FixCommand = fixAptGetUpgrade
	case err != nil:
		// debsecan failed (no vulnerability data / no network / bad suite) and
		// produced no findings — we CANNOT tell whether the host is affected.
		// Report UNKNOWN, not a clean NOT_AFFECTED (the false-OK: a failed scan read
		// as "you're safe"). Surface debsecan's own message so the cause is visible.
		result.Status = models.CVEUnknown
		result.StatusReason = "debsecan could not run — CVE exposure NOT verified for " + cveID
		if msg := firstNonEmptyLine(string(res.Stderr)); msg != "" {
			result.StatusReason += " (" + truncateRunes(msg, 120) + ")"
		}
	default:
		result.Status = models.CVENotAffected
		result.StatusReason = "debsecan: no installed package is affected by " + cveID
	}
	return result
}

// isUbuntu checks etcOSRelease for Ubuntu. Reads the file directly instead of
// shelling out to `sh -c "grep -i ubuntu /etc/os-release"` — matches isKali's
// pattern below; an unconditional subprocess spawn for a check this cheap was
// unnecessary (subprocess-wrappers-03).
func isUbuntu() bool {
	data, err := readFile(etcOSRelease) // #nosec G304
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(string(data)), "ubuntu")
}

// isKali checks etcOSRelease for Kali Linux.
func isKali() bool {
	data, err := readFile(etcOSRelease) // #nosec G304
	if err != nil {
		return false
	}
	lower := strings.ToLower(string(data))
	return strings.Contains(lower, "id=kali") || strings.Contains(lower, `id="kali"`)
}

// ScanAllCVEs scans all pending security advisories with CVE assignments.
// This is the "fresh install" use case — shows everything vulnerable at once.
//
// When NO supported package manager is installed AND a staged OVAL feed is
// present, it falls back to scanning that feed (the minimal / air-gapped host
// with a pre-downloaded feed but no advisory tool). The package manager stays
// the primary source whenever one exists: it knows the enabled repos and what's
// actually pending, where an OVAL feed over-reports every historical CVE whose
// fix outranks the installed version. Crucially the fallback does NOT trigger on
// a package manager that merely *failed* this run — those failures are often
// transient (cold metadata, a lock, load), so falling back on them would make
// the CVE verdict flap between the package manager and OVAL run-to-run. A
// transient failure stays the honest "scan failed → couldn't verify" INFO.
func ScanAllCVEs(ctx context.Context) *models.CVEAllResult {
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second) // 120s: list + CVE enrichment both need time
	defer cancel()

	res := scanAllViaPackageManager(ctx)
	if cveNoPackageManager(res) {
		if oval := scanAllViaOVAL(ctx); oval != nil {
			return oval
		}
	}
	return res
}

// scanAllViaPackageManager runs the distro's native advisory scan (the primary,
// authoritative source on a connected host).
func scanAllViaPackageManager(ctx context.Context) *models.CVEAllResult {
	if _, err := lookPath(cmdZypper); err == nil {
		return markCVEStaleMetadata(scanAllZypper(ctx))
	}
	if _, err := lookPath("dnf"); err == nil {
		return markCVEStaleMetadata(scanAllDNF(ctx))
	}
	if _, err := lookPath(cmdAptGet); err == nil {
		return markCVEStaleMetadata(scanAllApt(ctx))
	}
	if _, err := lookPath("pacman"); err == nil {
		return scanAllPacman(ctx) // pacman has no cached-index age concept here
	}
	if _, err := lookPath("tdnf"); err == nil {
		return markCVEStaleMetadata(scanAllTDNF(ctx))
	}
	return &models.CVEAllResult{
		StatusReason: "no supported package manager found — CVE exposure NOT verified",
		ScanFailed:   true,
	}
}

// markCVEStaleMetadata downgrades a clean "no pending advisories" CVE result to
// unverified when the package index is stale or absent. A cold/never-refreshed
// cache reports zero CVEs not because the host is patched but because it has no
// advisory data — which would otherwise read as a confident "no CVEs" (a security
// false-OK, the #476 cold-cache class). Mirrors the packages collector's
// markStaleMetadata; the "exposure NOT verified" reason routes checkCVEHealth to
// an honest INFO. Only the clean (Total==0) path is touched — real findings and
// already-failed scans pass through unchanged.
func markCVEStaleMetadata(r *models.CVEAllResult) *models.CVEAllResult {
	if r == nil || r.Total > 0 || r.PackageManager == "" {
		return r
	}
	reason := strings.ToLower(r.StatusReason)
	clean := strings.Contains(reason, "up to date") ||
		strings.Contains(reason, "no pending") ||
		strings.Contains(reason, "no vulnerable")
	if !clean {
		return r // a failed/other reason already handled by cveScanUnavailable
	}
	// Both downgrades produce an "exposure NOT verified" result — mark ScanFailed so
	// the renderer shows an unverified ⚠️, not the green ✅ the clean Total==0 path
	// gets. Without this a 781-day-stale apt index reads as "you're fine" (the #565
	// false-OK class — found live on Ubuntu 24.04 with a cold cache).
	age, found := packageMetadataAgeDays(r.PackageManager)
	if !found {
		r.StatusReason = "update metadata absent — CVE exposure NOT verified; refresh the index (e.g. apt update / dnf makecache / zypper refresh) and rescan"
		r.ScanFailed = true
	} else if age > packageMetadataStaleDays {
		r.StatusReason = fmt.Sprintf("update metadata is %d days old (stale) — CVE exposure NOT verified; refresh the index and rescan", age)
		r.ScanFailed = true
	}
	return r
}

// cveNoPackageManager reports whether no supported package-manager advisory
// source exists at all — the stable, unambiguous condition for falling back to a
// staged OVAL feed. It deliberately does NOT trigger on a package manager that
// is present but reported "0 pending" (authoritative — don't override with the
// noisier OVAL view) or that merely failed this run (often transient — falling
// back would flap the verdict between the package manager and OVAL). Validated on
// SLES 16 arm64, where a cold-cache zypper failure on the first run briefly
// tripped a broader "failed" trigger before this was narrowed to no-PM.
func cveNoPackageManager(r *models.CVEAllResult) bool {
	return r == nil || r.PackageManager == ""
}

// scanAllViaOVAL scans a staged OVAL sidecar feed and shapes the result like a
// package-manager scan so health renders it identically. Returns nil when no
// feed is staged or the scan errors (caller keeps the package-manager result).
func scanAllViaOVAL(ctx context.Context) *models.CVEAllResult {
	ovalPath := cvedata.FindOVALFile(readDistroID())
	if ovalPath == "" {
		return nil
	}
	results, err := cvedata.ScanOVALPackages(ctx, ovalPath)
	if err != nil {
		return nil
	}
	return ovalToCVEAllResult(results, ovalPath)
}

// ovalToCVEAllResult buckets OVAL CVSS findings into the CVEAllResult shape the
// health heuristic consumes (Critical ≥9.0 → CRIT, Important ≥7.0 → WARN, the
// same thresholds as `dsd cve --oval-scan`).
func ovalToCVEAllResult(results []cvedata.OVALCVSSResult, ovalPath string) *models.CVEAllResult {
	out := &models.CVEAllResult{
		PackageManager: "oval:" + filepath.Base(ovalPath),
		FixCommand:     fixCommand(),
		StatusReason:   "package manager unavailable — scanned staged OVAL feed " + filepath.Base(ovalPath),
	}
	for _, r := range results {
		adv := models.CVEAdvisory{
			ID:       r.CVEID,
			CVEs:     r.CVEID,
			Severity: r.Severity,
			Summary:  strings.Join(r.Installed, ", "),
		}
		switch {
		case r.CVSS3 >= 9.0:
			out.Critical = append(out.Critical, adv)
		case r.CVSS3 >= 7.0:
			out.Important = append(out.Important, adv)
		case r.CVSS3 >= 4.0:
			out.Moderate = append(out.Moderate, adv)
		default:
			out.Low = append(out.Low, adv)
		}
	}
	out.Total = len(out.Critical) + len(out.Important) + len(out.Moderate) + len(out.Low)
	return out
}

// scanAllZypper uses `zypper list-patches --category security` to find all
// pending CVE-tagged advisories. Parses severity and advisory IDs.
func scanAllZypper(ctx context.Context) *models.CVEAllResult {
	result := &models.CVEAllResult{PackageManager: cmdZypper}

	// runCmdCombined + lock retry, mirroring the package collector's collectZypper
	// (#480): `zypper list-patches` shares the one global zypp lock and EXITS NON-ZERO
	// when patches are applicable (writing the table to stdout). Plain runCmd dropped
	// that output on the non-zero exit, so a system WITH pending security patches read
	// as ScanFailed (a missed-CVE under-report); and a sibling collector holding the
	// lock (exit 7) made it flap to "failed" instead of retrying. Keep the output and
	// retry the lock; only an EMPTY result is a genuine failure.
	var out string
	var err error
	locked := false
	for attempt := 0; attempt < 5; attempt++ {
		out, err = runCmdCombined(ctx, "zypper", zypperNoRefresh, "--non-interactive", "--no-color",
			"list-patches", "--category", "security")
		locked = err != nil && zypperLocked(out)
		if !locked {
			break
		}
		if !sleepCtx(ctx, 800*time.Millisecond) {
			break // ctx cancelled — don't spin
		}
	}
	if locked {
		// Held the whole retry budget — a sibling zypper collector has the lock. Check
		// this BEFORE emptiness: runCmdCombined folds the lock message (stderr) into out,
		// so out is non-empty, and a len(out)==0 test would miss it → a false "no CVEs".
		result.StatusReason = "zypper is locked by another process — security patches not scanned"
		result.ScanFailed = true
		return result
	}

	// The message is zypper's own line, not words in a table row's summary: a
	// needed security row always wins over it.
	hasNoPatchMsg := len(zypperNeededSecurityRows(out)) == 0 && zypperSaysNoPatches(out)
	// A non-lock error with NEITHER the patch table NOR a "no patches" message is a
	// genuine failure (tool absent, permission, broken repo) — never a clean "no CVEs".
	// An error WITH the table is the patches-needed exit (100/101): keep parsing it.
	if err != nil && !strings.Contains(out, "|") && !hasNoPatchMsg {
		result.StatusReason = "zypper list-patches failed: " + err.Error()
		result.ScanFailed = true
		return result
	}
	if hasNoPatchMsg {
		result.StatusReason = "no pending security patches — system is up to date"
		result.FixCommand = fixZypperSecurity
		return result
	}

	// Parse pipe-delimited table:
	// Repository | Patch Name | Category | Severity | Interactive | Status | Since | Summary
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "|") {
			continue
		}
		fields := strings.Split(line, "|")
		if len(fields) < 7 {
			continue
		}
		status := strings.TrimSpace(strings.ToLower(fields[5]))
		if status != "needed" {
			continue
		}
		category := strings.TrimSpace(strings.ToLower(fields[2]))
		if category != "security" {
			continue
		}
		// Summary is the last field (index 6 with 7 cols, index 7 with 8 cols)
		summary := strings.TrimSpace(fields[len(fields)-1])

		advisory := models.CVEAdvisory{
			ID:       strings.TrimSpace(fields[1]),
			Severity: strings.TrimSpace(fields[3]),
			Summary:  summary,
		}

		switch strings.ToLower(advisory.Severity) {
		case "critical":
			result.Critical = append(result.Critical, advisory)
		case "important":
			result.Important = append(result.Important, advisory)
		case "moderate":
			result.Moderate = append(result.Moderate, advisory)
		default:
			result.Low = append(result.Low, advisory)
		}
	}

	result.Total = len(result.Critical) + len(result.Important) +
		len(result.Moderate) + len(result.Low)
	result.FixCommand = fixZypperSecurity
	return result
}

// scanAllDNF uses `dnf updateinfo list security` / `dnf advisory list --security`.
func scanAllDNF(ctx context.Context) *models.CVEAllResult {
	result := &models.CVEAllResult{PackageManager: "dnf"}

	// Try DNF5 first, then DNF4. --cacheonly means this only ever reads dnf's
	// existing local cache — never refreshes metadata or touches the network.
	out, err := runCmd(ctx, "dnf", dnfCacheOnly, "advisory", "list", flagSecurity, flagQuiet)
	if err != nil {
		out, err = runCmd(ctx, "dnf", dnfCacheOnly, cmdUpdateinfo, "list", "security", flagQuiet)
	}
	if err != nil && len(out) == 0 {
		if ctx.Err() != nil {
			// A cancelled/deadline-exceeded call is an honest "ran out of time,"
			// not "no cache" — say so distinctly.
			result.StatusReason = "dnf advisory scan timed out — retry"
		} else {
			// --cacheonly itself failed outright — almost always means there is no
			// local dnf metadata cache yet. Never silently fall through to a clean
			// 0-CVE verdict here.
			result.StatusReason = "could not check: no cached dnf metadata available (dnf --cacheonly) — run 'dnf makecache' manually as root, then rescan"
		}
		result.ScanFailed = true
		return result
	}
	if strings.TrimSpace(out) == "" {
		result.StatusReason = "no pending security advisories — system is up to date"
		result.FixCommand = fixDNFSecurity
		return result
	}

	// DNF output format varies by version and distro:
	//   DNF4/RHEL: "RHSA-2026:7383  Critical/Sec.  cockpit-344.x86_64"  (3 fields)
	//   DNF5:      "RHSA-2025:1234  security  critical  package-1.2.3"   (4 fields)
	// Both formats deduplicated by advisory ID.
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		id := fields[0]
		if seen[id] {
			continue
		}
		seen[id] = true

		// Extract severity: try fields[1] first (RHEL dnf4: "Critical/Sec."),
		// then fields[2] (dnf5: "security" "critical" "package").
		rawSev := fields[1]
		if strings.EqualFold(rawSev, "security") && len(fields) >= 3 {
			rawSev = fields[2]
		}
		// Strip "/Sec." suffix from RHEL dnf4 output
		rawSev = strings.TrimSuffix(rawSev, "/Sec.")

		advisory := models.CVEAdvisory{
			ID:       id,
			Severity: rawSev,
		}
		if len(fields) >= 3 {
			advisory.Summary = strings.Join(fields[2:], " ")
		}
		switch strings.ToLower(rawSev) {
		case "critical":
			result.Critical = append(result.Critical, advisory)
		case "important":
			result.Important = append(result.Important, advisory)
		case "moderate":
			result.Moderate = append(result.Moderate, advisory)
		default:
			result.Low = append(result.Low, advisory)
		}
	}

	result.Total = len(result.Critical) + len(result.Important) +
		len(result.Moderate) + len(result.Low)
	result.FixCommand = fixDNFSecurity

	// On subscribed RHEL, enrich advisories with CVE IDs from `dnf updateinfo info`.
	// This is a best-effort pass — falls through silently if not subscribed.
	enrichDNFAdvisoryWithCVEs(ctx, result)

	return result
}

// enrichDNFAdvisoryWithCVEs runs `dnf updateinfo info --security` to extract
// the CVE ID(s) for each advisory and populates advisory.CVEs.
// Only works on subscribed RHEL/Rocky — fails silently on unregistered systems.
func enrichDNFAdvisoryWithCVEs(ctx context.Context, result *models.CVEAllResult) {
	eCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	out, err := runCmd(eCtx, "dnf", dnfCacheOnly, cmdUpdateinfo, "info", flagSecurity, flagQuiet)
	if err != nil || len(out) == 0 {
		result.SubscriptionNote = rhSubscriptionNote()
		return
	}

	// Parse: lines are "       CVEs: CVE-XXXX-YYYY" after an "  Update ID: RHSA-..." block
	cveMap := make(map[string]string) // advisory ID → CVE ID(s)
	currentID := ""
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Update ID:") {
			currentID = strings.TrimSpace(strings.TrimPrefix(line, "Update ID:"))
		} else if strings.HasPrefix(line, "CVEs:") && currentID != "" {
			cve := strings.TrimSpace(strings.TrimPrefix(line, "CVEs:"))
			if cve != "" {
				if existing := cveMap[currentID]; existing != "" {
					cveMap[currentID] = existing + ", " + cve
				} else {
					cveMap[currentID] = cve
				}
			}
		}
	}
	if len(cveMap) == 0 {
		result.SubscriptionNote = rhSubscriptionNote()
		return
	}

	// Populate CVEs field on each advisory
	for i := range result.Critical {
		if cves, ok := cveMap[result.Critical[i].ID]; ok {
			result.Critical[i].CVEs = cves
		}
	}
	for i := range result.Important {
		if cves, ok := cveMap[result.Important[i].ID]; ok {
			result.Important[i].CVEs = cves
		}
	}
	for i := range result.Moderate {
		if cves, ok := cveMap[result.Moderate[i].ID]; ok {
			result.Moderate[i].CVEs = cves
		}
	}
	for i := range result.Low {
		if cves, ok := cveMap[result.Low[i].ID]; ok {
			result.Low[i].CVEs = cves
		}
	}
}

// rhSubscriptionNote returns an appropriate hint when CVE enrichment fails
// on a RHEL-family system. Distinguishes: not root, not registered, expired.
func rhSubscriptionNote() string {
	distro := strings.ToLower(ReadDistroID())
	// Fedora is free — never uses subscription-manager, skip entirely
	if strings.Contains(distro, "fedora") {
		return ""
	}
	rhFamily := strings.Contains(distro, "rhel") ||
		strings.Contains(distro, "red hat") ||
		strings.Contains(distro, "rocky") ||
		strings.Contains(distro, "alma") ||
		strings.Contains(distro, "centos")
	if !rhFamily {
		return ""
	}
	// Non-root: subscription-manager needs root to refresh repo metadata
	if getuid() != 0 {
		return "ℹ️  CVE IDs require root access on RHEL — run: sudo dsd cve --all"
	}
	// Root: check for entitlement certificates — present when registered
	entries, err := readDirNames("/etc/pki/entitlement")
	if err != nil || len(entries) == 0 {
		return "⚠️  System not registered with Red Hat — CVE IDs unavailable\n" +
			"   → to register: subscription-manager register --username=<user> --password=<pass>\n" + // NOSONAR — <pass> is a placeholder in user-facing help text, not a credential
			"   → or activate: subscription-manager attach --auto"
	}
	// Has certs but no CVE data — may be expired or repos not synced
	hasPEM := false
	for _, e := range entries {
		if strings.HasSuffix(e, ".pem") && !strings.HasSuffix(e, "-key.pem") {
			hasPEM = true
			break
		}
	}
	if !hasPEM {
		return "⚠️  No entitlement certificates found — subscription may have expired\n" +
			"   → to check:  subscription-manager status\n" +
			"   → to renew:  subscription-manager attach --auto"
	}
	// Certs present but dnf returned no info — repos may need refresh
	return "ℹ️  Subscription active but CVE data unavailable — try: dnf makecache --refresh"
}

// scanAllApt uses apt-get to list security updates.
// based on the package name. Ubuntu/Debian don't expose CVSS in apt metadata,
// so we use a known-critical package list as a heuristic.
func aptPackageSeverity(pkg string) string {
	// Strip architecture suffix: libssl3t64:amd64 → libssl3t64
	if idx := strings.Index(pkg, ":"); idx > 0 {
		pkg = pkg[:idx]
	}
	// Strip version suffix: libssl3t64=3.0.13 → libssl3t64
	if idx := strings.Index(pkg, "="); idx > 0 {
		pkg = pkg[:idx]
	}
	pkgLower := strings.ToLower(pkg)

	// CRITICAL: kernel, libc, privilege escalation, code execution vectors
	criticalPrefixes := []string{
		"linux-image", "linux-kernel",
	}
	criticalContains := []string{
		"libc6", "libc-bin", "libc-dev",
		"pkexec", "polkit",
		"sudo",
		"openssh", "openssl", "libssl",
	}
	for _, p := range criticalPrefixes {
		if strings.HasPrefix(pkgLower, p) {
			return "CRITICAL"
		}
	}
	for _, c := range criticalContains {
		if strings.Contains(pkgLower, c) {
			return "CRITICAL"
		}
	}

	// HIGH: network-facing, crypto, browser engine, container runtime
	highContains := []string{
		"curl", "libcurl",
		"wget",
		"webkit", "javascript",
		"firefox", "chromium",
		"docker", "containerd", "runc",
		"libssh", "openssh",
		"nss", "libnss",
		"gnutls", "libgnutls",
		"krb5", "libkrb5",
		"bind9", "named",
		"nginx", "apache2",
		"python3", "perl", "ruby",
		"libxml2", "libexpat",
		"policykit", "libpolkit",
		"dbus", "libdbus",
	}
	for _, c := range highContains {
		if strings.Contains(pkgLower, c) {
			return "IMPORTANT"
		}
	}

	// MODERATE: system utilities with known CVE patterns
	moderateContains := []string{
		"util-linux", "bsdutils", "mount",
		"glib", "libglib",
		"freetype", "libfreetype",
		"tiff", "libtiff",
		"png", "libpng",
		"jpeg", "libjpeg",
		"avahi",
		"ntfs-3g",
		"kmod",
		"vim",
	}
	for _, c := range moderateContains {
		if strings.Contains(pkgLower, c) {
			return "MODERATE"
		}
	}

	return "LOW"
}

func scanAllApt(ctx context.Context) *models.CVEAllResult {
	result := &models.CVEAllResult{PackageManager: "apt"}

	// apt-get --simulate upgrade lists all pending upgrades.
	// We filter to security repos by matching the repo string in each line.
	out, err := runCmd(ctx, cmdAptGet, "--simulate", "upgrade")
	if err != nil && len(out) == 0 {
		// Reassign err so the both-failed case is distinguishable below — without
		// it, a failed apt (lock held, broken sources, no privilege) parsed to 0
		// advisories and reported "no pending upgrades found" → a green CVE OK on a
		// host we never actually scanned (false-OK).
		out, err = runCmd(ctx, cmdAptGet, "--simulate", "dist-upgrade")
	}

	var advisories []models.CVEAdvisory
	for _, line := range strings.Split(out, "\n") {
		// apt output: "Inst package [old] (new source/suite [arch])"
		if !strings.HasPrefix(line, "Inst") {
			continue
		}
		lineLower := strings.ToLower(line)
		// Filter to security repositories only.
		// Patterns: debian-security, ubuntu resolute-security, *-security
		if !strings.Contains(lineLower, "security") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pkg := fields[1]
		advisories = append(advisories, models.CVEAdvisory{
			ID:       pkg,
			Severity: aptPackageSeverity(pkg),
			Summary:  strings.Join(fields[2:], " "),
		})
	}

	// Bucket by severity
	result.Total = len(advisories)
	for _, a := range advisories {
		switch a.Severity {
		case "CRITICAL":
			result.Critical = append(result.Critical, a)
		case "HIGH", "IMPORTANT":
			result.Important = append(result.Important, a)
		case "MODERATE":
			result.Moderate = append(result.Moderate, a)
		default:
			result.Low = append(result.Low, a)
		}
	}
	result.FixCommand = fixAptGetUpgrade
	result.StatusReason = aptScanStatusReason(result.Total, err)
	result.ScanFailed = result.Total == 0 && err != nil
	return result
}

// aptScanStatusReason picks the StatusReason for an apt scan from the advisory
// count and the final apt-get error. Zero advisories with a command error means
// apt could NOT run (lock, broken sources, no privilege) — reported as "failed"
// so the health layer surfaces INFO "scan unavailable" rather than a false-OK
// "no pending upgrades" / green CVE OK. (Mirrors the zypper/dnf failure paths;
// apt was the lone sibling that silently read clean when the scan failed.)
func aptScanStatusReason(total int, err error) string {
	if total > 0 {
		return "" // real advisories found — report them, no status note
	}
	if err != nil {
		return "apt-get --simulate upgrade failed: " + err.Error()
	}
	return "no pending upgrades found"
}

// trySnapshotFallback checks a pre-converted DashDiag snapshot file.
// The snapshot is generated by: scripts/update-cve-data.sh
// and placed in /var/lib/dsd/cvedata.json.gz (or other standard paths).
func trySnapshotFallback(ctx context.Context, cveID string) *models.CVEResult {
	snapPath := cvedata.FindSnapshot()
	if snapPath == "" {
		return nil
	}
	snap, err := cvedata.LoadSnapshot(snapPath)
	if err != nil || snap.IsEmpty() {
		return nil
	}
	entry, ok := snap.Lookup(cveID)
	if !ok {
		return nil
	}

	// Match distro key against installed distro
	distroID := readDistroID()
	distroKey := distroKeyFor(distroID)
	pkgs, ok := entry.Affected[distroKey]
	if !ok || len(pkgs) == 0 {
		return &models.CVEResult{
			CVE:          cveID,
			Status:       models.CVENotAffected,
			StatusReason: "snapshot: CVE not applicable for " + distroKey,
		}
	}

	// Compare each affected package against installed versions
	installed, err := cvedata.QueryInstalledRPM(ctx)
	if err != nil {
		return nil
	}
	installedMap := make(map[string]string, len(installed))
	for _, p := range installed {
		installedMap[p.Name] = p.EVR
	}

	var vulnerable []models.CVEPackage
	for _, p := range pkgs {
		evr, present := installedMap[p.Name]
		if !present {
			continue
		}
		if cvedata.IsVulnerable(evr, p.FixedIn) {
			vulnerable = append(vulnerable, models.CVEPackage{
				Name:    p.Name,
				Version: evr,
				FixedIn: p.FixedIn,
			})
		}
	}

	r := &models.CVEResult{
		CVE:            cveID,
		PackageManager: "snapshot:" + snapPath,
		StatusReason:   entry.Summary,
	}
	if len(vulnerable) > 0 {
		r.Status = models.CVEVulnerable
		r.AffectedPackages = vulnerable
		r.FixCommand = fixCommand()
	} else {
		r.Status = models.CVEPatched
		r.StatusReason = "snapshot: all affected packages are up to date"
	}
	return r
}

func distroKeyFor(distroID string) string {
	lower := strings.ToLower(distroID)
	switch {
	case strings.Contains(lower, "sles") || lower == "sle":
		return "sles:16"
	case strings.Contains(lower, "tumbleweed") || lower == "opensuse-tumbleweed":
		return "opensuse-tumbleweed"
	case strings.Contains(lower, "rhel") || lower == "rhel":
		return "rhel:10"
	case strings.Contains(lower, "fedora"):
		return "fedora:44"
	default:
		return lower
	}
}

// checkCVEPacman checks a specific CVE on Arch Linux using arch-audit.
// arch-audit output: "package is affected by CVE-XXXX-YYYY [Severity]: description"
// Falls back to the Arch Linux security tracker URL when arch-audit is not installed.
func checkCVEPacman(ctx context.Context, cveID string) *models.CVEResult {
	result := &models.CVEResult{CVE: cveID, PackageManager: "pacman"}

	if !hasCmd(cmdArchAudit) {
		result.Status = models.CVEUnknown
		result.StatusReason = "install arch-audit for CVE scanning: pacman -S arch-audit"
		result.FallbackURL = archLinuxCVEURL + strings.ToLower(cveID)
		return result
	}

	// runCmdOutput, not runCmd: arch-audit exits non-zero when it reports
	// affected/upgradable packages — exactly the case this check needs to read
	// from stdout. runCmd would discard that on the non-zero exit, so a
	// genuinely-vulnerable system read as CVEUnknown instead of CVEVulnerable
	// (same exit-code-carries-findings reason checkCVEZypper uses runCmdOutput).
	out, err := runCmdOutput(ctx, cmdArchAudit, "--format", "%n %c %s")
	if err != nil && len(out) == 0 {
		result.Status = models.CVEUnknown
		result.StatusReason = archAuditFailed + err.Error()
		result.FallbackURL = archLinuxCVEURL + strings.ToLower(cveID)
		return result
	}

	// internal-collectors-07-05: mirrors scanAllPacman's (07-01) and
	// checkCVEZypper's (07-03) hardening — the guard above only catches
	// err+empty output. A non-zero exit with SOME non-empty, non-matching
	// stdout (a repo/lock/permission warning arch-audit printed before
	// failing) fell straight through to the parse loop below, found no row
	// matching cveID, and returned a confident CVENotAffected. "CVE-" is
	// this format's structural marker for a genuine record (every real row
	// has a CVE-XXXX-YYYY column, unlike scanAllPacman's -u output whose
	// marker is "is affected by") — its total absence means arch-audit
	// never produced its normal report at all, a genuine failure, never a
	// silent "not affected".
	if err != nil && !strings.Contains(out, "CVE-") {
		result.Status = models.CVEUnknown
		result.StatusReason = archAuditFailed + err.Error()
		result.FallbackURL = archLinuxCVEURL + strings.ToLower(cveID)
		return result
	}

	// arch-audit --format "%n %c %s" output: "pkgname CVE-XXXX-YYYY,CVE-XXXX-ZZZZ severity"
	var pkgs []models.CVEPackage

	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !cvedata.MentionsCVE(line, cveID) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 1 {
			continue
		}
		severity := ""
		if len(fields) >= 3 {
			severity = archAuditSeverity(fields[len(fields)-1])
		}
		pkgs = append(pkgs, models.CVEPackage{
			Name:     fields[0],
			Severity: severity,
		})
	}

	if len(pkgs) > 0 {
		result.Status = models.CVEVulnerable
		result.AffectedPackages = pkgs
		result.FixCommand = fixPacmanSyu
	} else {
		result.Status = models.CVENotAffected
		result.StatusReason = "arch-audit: no installed packages affected by " + cveID
	}
	return result
}

// scanAllPacman uses arch-audit to list all vulnerable packages on Arch Linux.
// arch-audit queries the Arch Linux Security Tracker and cross-references
// installed packages.
func scanAllPacman(ctx context.Context) *models.CVEAllResult {
	result := &models.CVEAllResult{PackageManager: "pacman"}

	if !hasCmd(cmdArchAudit) {
		result.StatusReason = "install arch-audit for CVE scanning: pacman -S arch-audit"
		result.ScanFailed = true
		return result
	}

	// arch-audit default output: "pkgname is affected by CVE-XXXX [Severity]: description"
	// runCmdOutput, not runCmd — see checkCVEPacman above: arch-audit exits
	// non-zero exactly when it has findings to report.
	out, err := runCmdOutput(ctx, cmdArchAudit, "-u")
	if err != nil && len(out) == 0 {
		result.StatusReason = archAuditFailed + err.Error()
		result.ScanFailed = true
		return result
	}

	// internal-collectors-07-01: the guard above only catches err+empty
	// output — a non-zero exit with SOME non-empty, non-matching stdout (a
	// repo/lock/permission warning arch-audit printed before failing) fell
	// straight through to the "no vulnerable packages found" branch below,
	// reporting a confident clean scan. Mirror the zypper hardening
	// (internal-collectors-07-03): an error with no real arch-audit finding
	// line at all is a genuine failure, never a silent "up to date".
	if err != nil && !strings.Contains(out, "is affected by") {
		result.StatusReason = archAuditFailed + err.Error()
		result.ScanFailed = true
		return result
	}

	if strings.TrimSpace(out) == "" {
		result.StatusReason = "no vulnerable packages found — system is up to date"
		result.FixCommand = fixPacmanSyu
		return result
	}

	// arch-audit -u output: "pkgname is affected by CVE-XXXX, CVE-YYYY [Severity]: description"
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// Extract package name (first word)
		fields := strings.Fields(line)
		if len(fields) < 1 {
			continue
		}
		pkgName := fields[0]

		// Extract severity from "[Severity]" bracket
		severity := "unknown"
		if start := strings.Index(line, "["); start != -1 {
			if end := strings.Index(line[start:], "]"); end != -1 {
				severity = archAuditSeverity(line[start+1 : start+end])
			}
		}

		// Extract CVE IDs between "affected by" and "["
		cves := ""
		if idx := strings.Index(strings.ToLower(line), "affected by "); idx != -1 {
			rest := line[idx+len("affected by "):]
			if bracket := strings.Index(rest, "["); bracket != -1 {
				cves = strings.TrimSpace(rest[:bracket])
			}
		}

		// Extract description after "]:"
		summary := pkgName
		if idx := strings.Index(line, "]: "); idx != -1 {
			summary = strings.TrimSpace(line[idx+3:])
		}

		advisory := models.CVEAdvisory{
			ID:       pkgName,
			CVEs:     cves,
			Severity: severity,
			Summary:  summary,
		}

		switch severity {
		case "critical":
			result.Critical = append(result.Critical, advisory)
		case "important":
			result.Important = append(result.Important, advisory)
		case "moderate":
			result.Moderate = append(result.Moderate, advisory)
		default:
			result.Low = append(result.Low, advisory)
		}
	}

	result.Total = len(result.Critical) + len(result.Important) +
		len(result.Moderate) + len(result.Low)
	result.FixCommand = fixPacmanSyu
	return result
}

// tdnfUpdateInfoEntry mirrors one record of `tdnf -j updateinfo list --security`.
// Photon emits one entry per affected package; many share an UpdateID (a PHSA
// advisory), so callers dedupe by UpdateID. tdnf carries NO per-advisory CVSS
// severity (only Type == "Security"), so these fold to a single WARN at the
// health layer rather than a name/guess-minted CRIT — see pmInfersSeverity.
type tdnfUpdateInfoEntry struct {
	Type     string   `json:"Type"`
	UpdateID string   `json:"UpdateID"`
	Packages []string `json:"Packages"`
}

// checkCVETDNF checks a specific CVE on VMware Photon OS via tdnf. Photon ships
// no per-CVE query, so we scan `tdnf updateinfo info --security` (which lists CVE
// IDs in each advisory's Description) for the requested CVE. Found → vulnerable
// with the advisory/package; scan ran clean and absent → not affected; scan
// failed → UNKNOWN (never a silent NOT_AFFECTED — the false-OK).
func checkCVETDNF(ctx context.Context, cveID string) *models.CVEResult {
	result := &models.CVEResult{CVE: cveID, PackageManager: "tdnf"}

	out, err := runCmd(ctx, "tdnf", tdnfCacheOnly, cmdUpdateinfo, "info", flagSecurity)
	if err != nil && strings.TrimSpace(out) == "" {
		result.Status = models.CVEUnknown
		result.StatusReason = "tdnf updateinfo failed — CVE exposure NOT verified for " + cveID
		result.FallbackURL = "https://github.com/vmware/photon/wiki/Security-Update-" + photonMajor()
		return result
	}

	var pkgs []models.CVEPackage
	curPkg, curAdvisory := "", ""
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Name :"):
			curPkg = strings.TrimSpace(strings.TrimPrefix(line, "Name :"))
		case strings.HasPrefix(line, tdnfUpdateIDLabel):
			curAdvisory = tdnfTrimPatchPrefix(strings.TrimSpace(strings.TrimPrefix(line, tdnfUpdateIDLabel)))
		case strings.HasPrefix(line, "Description :"):
			if cvedata.MentionsCVE(line, cveID) {
				pkgs = append(pkgs, models.CVEPackage{
					Name:     strings.TrimSuffix(curPkg, ".rpm"),
					Advisory: curAdvisory,
				})
			}
		}
	}

	if len(pkgs) > 0 {
		result.Status = models.CVEVulnerable
		result.AffectedPackages = pkgs
		result.FixCommand = fixTDNFSecurity
		result.FixAdvisory = pkgs[0].Advisory
	} else {
		result.Status = models.CVENotAffected
		result.StatusReason = "tdnf: no pending Photon security advisory references " + cveID
	}
	return result
}

// scanAllTDNF lists all pending Photon security advisories via tdnf. It prefers
// the JSON output (`tdnf -j updateinfo list --security`) and falls back to the
// plain-text table. Advisories are deduped by PHSA ID and enriched with their CVE
// IDs from `tdnf updateinfo info`. Photon publishes no CVSS, so every advisory is
// bucketed as Important (WARN-worthy, never a false CRIT) — the health layer
// renders the no-CVSS caveat (see checkCVEHealth's tdnf branch).
func scanAllTDNF(ctx context.Context) *models.CVEAllResult {
	result := &models.CVEAllResult{PackageManager: "tdnf"}

	// No enabled repos → `tdnf updateinfo` returns nothing not because the host is
	// patched but because there is no advisory source. Report it as NOT verified
	// (routes checkCVEHealth to an INFO) rather than a confident "up to date" — the
	// false-OK the Broadcom repo migration (packages.vmware.com → packages.broadcom.com)
	// can otherwise produce.
	if !tdnfHasEnabledRepo(ctx) {
		result.StatusReason = "no enabled tdnf repositories — CVE exposure NOT verified (check: tdnf repolist)"
		result.ScanFailed = true
		return result
	}

	// internal-collectors-07-02 was investigated and found not reachable:
	// runCmd (used here, not runCmdOutput) unconditionally zeroes stdout
	// whenever the command exits non-zero (see runCmd in collector.go), so
	// parseTDNFUpdateInfoJSON can only return parsed=true (valid JSON) when
	// err is nil — "valid-but-empty JSON from a failed run" cannot occur via
	// this code path. The existing textErr+err fallback guard below already
	// covers a genuine tdnf failure.
	out, err := runCmd(ctx, "tdnf", tdnfCacheOnly, "-j", cmdUpdateinfo, "list", flagSecurity)
	entries, parsed, badField := parseTDNFUpdateInfoJSON(out)
	if !parsed {
		// JSON unavailable/garbled (older tdnf, refresh noise) or structurally
		// incomplete (schema drift) — fall back to text. badField is only set
		// for the schema-drift case (an operator watching --debug can tell a
		// tdnf schema change happened from a garbled/absent JSON payload).
		if badField != "" {
			debug.Log(ctx, "CVE", "tdnf JSON updateinfo missing an expected field, falling back to text", "field", badField)
		}
		textOut, textErr := runCmd(ctx, "tdnf", tdnfCacheOnly, cmdUpdateinfo, "list", flagSecurity)
		entries = parseTDNFUpdateInfoText(textOut)
		if len(entries) == 0 && textErr != nil && err != nil {
			result.StatusReason = "tdnf updateinfo failed: " + err.Error()
			result.ScanFailed = true
			return result
		}
	}

	if len(entries) == 0 {
		result.StatusReason = "no pending security advisories — system is up to date"
		result.FixCommand = fixTDNFSecurity
		return result
	}

	// Dedupe by advisory ID, aggregating the affected packages.
	byID := map[string]*models.CVEAdvisory{}
	var order []string
	for _, e := range entries {
		id := tdnfTrimPatchPrefix(e.UpdateID)
		if id == "" {
			continue
		}
		adv, ok := byID[id]
		if !ok {
			adv = &models.CVEAdvisory{ID: id, Severity: "Important"}
			byID[id] = adv
			order = append(order, id)
		}
		for _, p := range e.Packages {
			pkg := strings.TrimSuffix(p, ".rpm")
			if adv.Summary == "" {
				adv.Summary = pkg
			} else if !strings.Contains(adv.Summary, pkg) {
				adv.Summary += ", " + pkg
			}
		}
	}

	enrichTDNFAdvisoryWithCVEs(ctx, byID)

	for _, id := range order {
		result.Important = append(result.Important, *byID[id])
	}
	result.Total = len(result.Important)
	result.FixCommand = fixTDNFSecurity
	return result
}

// parseTDNFUpdateInfoJSON extracts the advisory records from `tdnf -j` output.
// tdnf may prefix the JSON with a metadata-refresh line, so it isolates the array
// between the first '[' and last ']'. Returns parsed=false when no JSON array is
// present, the JSON is malformed, OR the array is non-empty but any element is
// missing a field the verdict needs — UpdateID (the advisory id), Type, or a
// non-empty Packages list, the same fields parseTDNFUpdateInfoText requires —
// so the caller falls back to the text parser. badField names the first
// missing field found, for a diagnostic log line at the caller; it is only
// meaningful when parsed is false due to a schema mismatch (empty otherwise).
//
// No partial acceptance: a real tdnf schema change (renamed/dropped field)
// affects every element the same way, so one structurally incomplete element
// is reason enough to distrust the WHOLE payload for this run rather than
// silently keep the elements that happen to look fine — the exact "JSON
// succeeds but hides findings" class this parser was found to have (see
// docs/findings/2026-09-23-FINDING-tdnf-json-schema-silent-empty.md). A
// genuinely EMPTY array — real tdnf's correct "no pending advisories" answer —
// is unaffected: the loop below never runs, so it still returns parsed=true
// with zero entries, and the caller correctly does NOT fall back.
func parseTDNFUpdateInfoJSON(out string) (entries []tdnfUpdateInfoEntry, parsed bool, badField string) {
	start := strings.Index(out, "[")
	end := strings.LastIndex(out, "]")
	if start < 0 || end <= start {
		return nil, false, ""
	}
	if err := json.Unmarshal([]byte(out[start:end+1]), &entries); err != nil {
		return nil, false, ""
	}
	for _, e := range entries {
		switch {
		case e.UpdateID == "":
			return nil, false, "UpdateID"
		case e.Type == "":
			return nil, false, "Type"
		case len(e.Packages) == 0:
			return nil, false, "Packages"
		}
	}
	return entries, true, ""
}

// parseTDNFUpdateInfoText parses the plain `tdnf updateinfo list --security` table:
//
//	patch:PHSA-2026-5.0-0874 Security zlib-1.3.2-1.ph5.x86_64.rpm
func parseTDNFUpdateInfoText(out string) []tdnfUpdateInfoEntry {
	var entries []tdnfUpdateInfoEntry
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || !strings.HasPrefix(fields[0], "patch:") {
			continue
		}
		entries = append(entries, tdnfUpdateInfoEntry{
			Type:     fields[1],
			UpdateID: fields[0],
			Packages: []string{fields[len(fields)-1]},
		})
	}
	return entries
}

// enrichTDNFAdvisoryWithCVEs populates each advisory's CVEs field from
// `tdnf updateinfo info --security`, whose Description carries the CVE IDs
// (e.g. "Security fixes for {'CVE-2026-27171'}"). Best-effort — leaves CVEs
// empty when the info query fails.
func enrichTDNFAdvisoryWithCVEs(ctx context.Context, byID map[string]*models.CVEAdvisory) {
	eCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := runCmd(eCtx, "tdnf", tdnfCacheOnly, cmdUpdateinfo, "info", flagSecurity)
	if err != nil && strings.TrimSpace(out) == "" {
		return
	}
	curID := ""
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, tdnfUpdateIDLabel):
			curID = tdnfTrimPatchPrefix(strings.TrimSpace(strings.TrimPrefix(line, tdnfUpdateIDLabel)))
		case strings.HasPrefix(line, "Description :") && curID != "":
			adv, ok := byID[curID]
			if !ok {
				continue
			}
			for _, cve := range cveIDPattern.FindAllString(line, -1) {
				if !strings.Contains(adv.CVEs, cve) {
					if adv.CVEs == "" {
						adv.CVEs = cve
					} else {
						adv.CVEs += ", " + cve
					}
				}
			}
		}
	}
}

// tdnfTrimPatchPrefix strips tdnf's "patch:" prefix from an Update ID, leaving the
// bare PHSA advisory ID (e.g. "patch:PHSA-2026-5.0-0874" → "PHSA-2026-5.0-0874").
func tdnfTrimPatchPrefix(id string) string {
	return strings.TrimSpace(strings.TrimPrefix(id, "patch:"))
}

// tdnfRepo mirrors one record of `tdnf -j repolist`.
type tdnfRepo struct {
	Repo    string `json:"Repo"`
	Enabled bool   `json:"Enabled"`
}

// tdnfHasEnabledRepo reports whether tdnf has at least one enabled repository.
// With zero enabled repos, `tdnf updateinfo` returns empty regardless of the host's
// real patch state — so the security/CVE scanners must treat that as "couldn't
// verify", not a clean result. Conservative on read failure: returns true (assume
// repos present) so a transient `tdnf repolist` hiccup does NOT masquerade as
// "no repos" — the updateinfo path handles genuine query failures. Only a
// successfully-read, genuinely-empty enabled set returns false.
func tdnfHasEnabledRepo(ctx context.Context) bool {
	if out, err := runCmd(ctx, "tdnf", tdnfCacheOnly, "-j", "repolist"); err == nil {
		if n, ok := parseTDNFEnabledReposJSON(out); ok {
			return n > 0
		}
	}
	if out, err := runCmd(ctx, "tdnf", tdnfCacheOnly, "repolist"); err == nil {
		return parseTDNFEnabledReposText(out) > 0
	}
	return true // couldn't read repolist at all — don't assert "no repos"
}

// parseTDNFEnabledReposJSON counts enabled repos in `tdnf -j repolist` output.
// ok=false on a JSON parse error so the caller falls back to text.
func parseTDNFEnabledReposJSON(out string) (enabled int, ok bool) {
	var repos []tdnfRepo
	if err := json.Unmarshal([]byte(out), &repos); err != nil {
		return 0, false
	}
	for _, r := range repos {
		if r.Enabled {
			enabled++
		}
	}
	return enabled, true
}

// parseTDNFEnabledReposText counts enabled repos in plain `tdnf repolist` output
// (a header row plus one line per repo; the status column reads "enabled").
func parseTDNFEnabledReposText(out string) int {
	n := 0
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) > 0 && f[len(f)-1] == "enabled" {
			n++
		}
	}
	return n
}

// photonMajor returns the Photon major version from VERSION_ID (e.g. "5"), used
// to build the per-release security-advisory wiki URL. Defaults to "5".
func photonMajor() string {
	data, err := readFile(etcOSRelease)
	if err != nil {
		return "5"
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "VERSION_ID=") {
			v := strings.Trim(strings.TrimPrefix(line, "VERSION_ID="), `"`)
			if i := strings.Index(v, "."); i > 0 {
				return v[:i]
			}
			if v != "" {
				return v
			}
		}
	}
	return "5"
}

// archAuditSeverity maps arch-audit severity strings to dsd standard severities.
// arch-audit uses: Critical, High, Medium, Low
func archAuditSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "high":
		return "important"
	case "medium":
		return "moderate"
	case "low":
		return "low"
	default:
		return "low"
	}
}
