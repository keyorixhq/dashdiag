package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/dashdiag/internal/analysis"
	"github.com/keyorixhq/dashdiag/internal/baseline"
	"github.com/keyorixhq/dashdiag/internal/collectors"
	"github.com/keyorixhq/dashdiag/internal/debug"
	"github.com/keyorixhq/dashdiag/internal/drilldown"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/render"
	"github.com/keyorixhq/dashdiag/internal/runner"
	"github.com/keyorixhq/dashdiag/internal/selfupdate"
	"github.com/keyorixhq/dashdiag/internal/share"
	"github.com/keyorixhq/dashdiag/internal/store"
	"github.com/keyorixhq/dashdiag/internal/tips"
	"github.com/keyorixhq/dashdiag/internal/version"
)

// healthRunOpts groups the optional feature flags for a single health run,
// reducing the parameter count of runHealthOnce below the 7-param threshold.
type healthRunOpts struct {
	Terse           bool
	IncludePackages bool
	IncludeGPU      bool
	IncludeTLS      bool
	IncludeDeep     bool
	IncludeFirmware bool
	IncludeCVE      bool
	// DiskHistory attaches the previous run's disk measurement (live dsd
	// health only, see attachDiskHistory).
	DiskHistory bool
}

func init() {
	rootCmd.AddCommand(healthCmd)
	healthCmd.AddCommand(healthDeepCmd)
	healthCmd.Flags().Duration("watch-interval", 60*time.Second, "refresh interval for --watch mode")
	healthCmd.Flags().Bool("terse", false, "skip inline drill-down on WARN/CRIT (show minimal verdict only)")
	healthCmd.Flags().Bool("packages", false, "include package security advisory check (may be slow on unregistered systems)")
	healthCmd.Flags().Bool("gpu", false, "include the GPU health check (AMD and Intel via sysfs, NVIDIA via nvidia-smi)")
	healthCmd.Flags().Bool("tls", false, "include TLS certificate expiry check")
	healthCmd.Flags().Bool("deep", false, "extended analysis: per-core CPU breakdown, top memory consumers")
	healthCmd.Flags().Bool("firmware", false, "check for pending firmware upgrades via fwupd")
	healthCmd.Flags().Bool("cve", false, "include CVE security advisory scan (CVSS>=7 WARN, >=9 or CISA KEV CRIT; may be slow)")
	healthCmd.Flags().Bool("report", false, "write a shareable markdown report to dsd-report-<host>-<date>.md")
	healthCmd.Flags().Bool("report-html", false, "write a self-contained HTML report (printable to PDF) to dsd-report-<host>-<date>.html")
	healthCmd.Flags().Bool("blob", false, "emit a compact, copy-pasteable encoded report blob (network-optional; decode with `dsd decode`)")
	healthCmd.Flags().String("policy", "", "path to policy YAML — override thresholds and set CI exit behaviour")
	healthCmd.Flags().Bool("explain", false, "after the verdict, explain each flagged subsystem (see also: dsd explain)")
	healthCmd.Flags().Bool("fix", false, "after the verdict, list the remediation commands for each flagged subsystem")
	healthCmd.Flags().Bool("nagios", false, "single-line monitoring-plugin output (Nagios/Icinga/check_mk); exit 0/1/2")
	healthCmd.Flags().Bool("prometheus", false, "Prometheus exposition metrics (node_exporter textfile collector / scrape)")
	healthCmd.Flags().Bool("debug", false, "enable debug logging")
	healthCmd.Flags().Bool("diff", false, "show diff from previous run")
	healthCmd.Flags().Bool("since-deploy", false, "show metrics since last deploy")
	healthCmd.Flags().Bool("story", false, "human-readable narrative of current state")
	healthCmd.Flags().Bool("weekly", false, "show weekly usage report")
	healthCmd.Flags().Bool("yaml", false, "YAML output")
	healthCmd.Flags().Bool("layered", false, "group findings by abstraction layer (hardware / platform / OS & services)")
	healthCmd.Flags().String("post-mortem", "", "generate post-mortem for given incident ID")
	healthCmd.Flags().Bool("persist", false, "append a snapshot of this run to the local state store (~/.dsd/store.jsonl)")
	healthCmd.Flags().Bool("host-root", false, "acknowledge /proc, /sys, /dev are bind-mounted from the host — suppresses the container-diagnosis notice (see docs/CONTAINER.md)")
}

var healthCmd = &cobra.Command{
	Use:   "health",
	Short: "System health check — CPU, memory, disk, network (~5s)",
	// NoArgs: `dsd health --report somepath` used to accept somepath and ignore
	// it; --report is a boolean that writes into the current directory.
	Args: cobra.NoArgs,
	RunE: runHealth,
}

// healthDeepCmd is `dsd health deep` — equivalent to `dsd health --deep`.
// Runs all fast checks plus per-core CPU breakdown and top memory consumers.
var healthDeepCmd = &cobra.Command{
	Use:   "deep",
	Short: "Extended health check — per-core CPU, top memory consumers (~8s)",
	RunE: func(cmd *cobra.Command, args []string) error {
		// Set --deep on the parent command and delegate to runHealth
		if err := cmd.Parent().Flags().Set("deep", "true"); err != nil {
			return err
		}
		return runHealth(cmd.Parent(), args)
	},
}

// CVE exposure check — SHIPPED via `dsd health --cve` (CVEHealthCollector).
// Cross-references the package manager's pending security advisories (dnf/apt/
// zypper/pacman) against the CISA KEV catalog. WARN: advisories the manager rates
// Important/High. CRIT: advisories rated Critical, or any CISA KEV match. The
// bucket is the manager's published severity rating, not a CVSS score the
// advisory-list scan measures. KEV catalog is a local sidecar file (no cloud
// registration) — see `dsd cve info` for the fetch command.

// Backlog: CIS/STIG compliance checks — compare system config against CIS Benchmark
// or STIG profiles. Enterprise-only. Implement after core product is stable and paying
// customers exist. Estimated scope: ~2 weeks.

// errShareNotImplemented is returned for the hidden --share flag. It used to be
// accepted and silently ignored, so a script that passed it believed a share URL
// had been produced. The offline replacement is `dsd share`.
var errShareNotImplemented = errors.New("--share is not implemented (there is no share backend); use `dsd share` for a local redacted report")

func runHealth(cmd *cobra.Command, _ []string) error { //nolint:funlen // Cobra handler — flag-reading wiring only, no logic
	if shareFlag, _ := cmd.Flags().GetBool("share"); shareFlag {
		return errShareNotImplemented
	}
	ctx := context.Background()
	debugFlag, _ := cmd.Flags().GetBool("debug")
	ctx = debug.With(ctx, debugFlag)
	terse, _ := cmd.Flags().GetBool("terse")
	blobFlag, _ := cmd.Flags().GetBool("blob")
	mode := healthOutputMode(cmd)
	nagiosFlag, _ := cmd.Flags().GetBool("nagios")
	promFlag, _ := cmd.Flags().GetBool("prometheus")

	ctrCtx := collectors.ContainerContextViaSource()
	cloudEnv := collectors.CloudEnvironmentViaSource()
	profile := collectors.ProfileViaSource()
	debug.Logf(ctx, "Platform", "%s", profile.DebugLine())

	watchFlag, _ := cmd.Flags().GetBool("watch")
	if watchFlag {
		interval, _ := cmd.Flags().GetDuration("watch-interval")
		if err := validateWatchInterval(interval); err != nil {
			return err
		}
		return runWatch(ctx, interval, ctrCtx, cloudEnv, profile, mode)
	}

	state, _ := tips.LoadState()
	if state != nil {
		tips.MaybePrintReengagement(state, mode, version.Version)
	}

	// --story: try history first without running collectors
	storyFlag, _ := cmd.Flags().GetBool("story")
	if storyFlag {
		history, err := baseline.LoadHistory(48)
		if err == nil && len(history) >= 2 {
			fmt.Println(render.RenderStoryFromHistory(history))
			return nil
		}
		// Not enough history yet — fall through to live run
	}

	pkgFlag, _ := cmd.Flags().GetBool("packages")
	gpuFlag, _ := cmd.Flags().GetBool("gpu")
	tlsFlag, _ := cmd.Flags().GetBool("tls")
	deepFlag, _ := cmd.Flags().GetBool("deep")
	firmwareFlag, _ := cmd.Flags().GetBool("firmware")
	cveFlag, _ := cmd.Flags().GetBool("cve")
	reportFlag, _ := cmd.Flags().GetBool("report")
	reportHTMLFlag, _ := cmd.Flags().GetBool("report-html")
	policyPath, _ := cmd.Flags().GetString("policy")
	policy, err := loadPolicyIfSet(policyPath)
	if err != nil {
		// C1: a broken --policy file means no check ever ran — exit 3
		// (UNKNOWN), not the 1 a generic Cobra error would get (which
		// collides with a real WARN verdict). See fatalPreflightError.
		return fatalPreflight(err)
	}
	// Warn above crit can depend on the host's own defaults (io_await): check it
	// on the thresholds this host will use, before any collector runs.
	if policy != nil {
		hostThresh := analysis.DefaultThresholds(cloudEnv)
		if ctrCtx.InContainer {
			analysis.ApplyContainerThresholds(&hostThresh)
		}
		if err := analysis.CheckPolicyAgainst(hostThresh, policy); err != nil {
			fmt.Fprintf(os.Stderr, "dsd: policy error: %v\n", err)
			return fatalPreflight(err)
		}
	}

	opts := healthRunOpts{
		Terse:           terse,
		IncludePackages: pkgFlag,
		IncludeGPU:      gpuFlag,
		IncludeTLS:      tlsFlag,
		IncludeDeep:     deepFlag,
		IncludeFirmware: firmwareFlag,
		IncludeCVE:      cveFlag,
		DiskHistory:     true,
	}
	results, insights, snap, elapsed := runHealthOnce(ctx, ctrCtx, cloudEnv, profile, mode, opts, policy)
	// Before this run's baseline replaces the previous one (see
	// processGrowthInsights for why the snapshot itself is left as is).
	insights = append(insights, processGrowthInsights(results, snap)...)

	weeklyFlag, _ := cmd.Flags().GetBool("weekly")
	sdFlag, _ := cmd.Flags().GetBool("since-deploy")
	pmFlag, _ := cmd.Flags().GetString("post-mortem")

	// Alternate machine/report output modes — each is a self-contained early
	// return (mutually exclusive by flag), extracted so runHealth's main body
	// covers only the interactive render path.
	if handled, err := handleNagiosMode(nagiosFlag, results, insights, snap); handled {
		return err
	}
	if handled, err := handlePrometheusMode(promFlag, results, insights, snap); handled {
		return err
	}
	if handled, err := handleBlobMode(blobFlag, results, insights, snap); handled {
		return err
	}
	if handled, err := handleWeeklyMode(weeklyFlag); handled {
		return err
	}
	if sdFlag {
		return baseline.RunSinceDeployDiff(mode)
	}
	if handled, err := handlePostMortemMode(pmFlag, snap, insights, mode); handled {
		return err
	}

	persistFlag, _ := cmd.Flags().GetBool("persist")
	if persistFlag && snap != nil {
		persistHealthRun(ctx, snap, results, insights)
	}

	exitCode, noticeW := printHealthResults(cmd, ctrCtx, mode, results, insights, snap, elapsed, deepFlag)

	writeHealthReports(ctx, reportFlag, reportHTMLFlag, snap, insights, elapsed, noticeW)
	exitCode = applyHealthPolicyGate(policy, policyPath, mode, insights, exitCode)
	qrFlag, _ := cmd.Flags().GetBool("qr")
	printHealthFooter(mode, qrFlag, state, elapsed)

	if exitCode > 0 {
		os.Exit(exitCode)
	}
	return nil
}

// persistHealthRun appends a snapshot of this health run to the local store.
// Failures are printed to stderr but never abort the run — persistence is
// best-effort; the health output is the primary product.
// After a successful append, it reads the previous entry and prints a one-line
// drift summary to stderr when any check status changed.
// defaultMaxHistory is the maximum number of entries kept per hostname in the
// local store. At one entry per day this is ~1 year of history.
const defaultMaxHistory = 365

func persistHealthRun(ctx context.Context, snap *baseline.Snapshot, results []runner.Result, insights []models.Insight) {
	path := store.StorePath()

	// Read the most-recent prior entry before we write — we need the pre-append
	// state to compute a meaningful diff.
	prior, perr := store.ReadAll(path, snap.Hostname, 1)
	if perr != nil {
		// An unreadable history is not a first run: say so, so a missing drift
		// line is not mistaken for "nothing changed".
		fmt.Fprintf(os.Stderr, "dsd: history is unreadable (%v) — no drift summary against the previous run; this run is still recorded if the store is writable\n", perr)
	}

	// The verdict recorded in history is the same one every other output shows
	// (render.Verdict): a run that could not verify itself is recorded WARN.
	cur := render.HistoryEntry(snap, results, insights)
	// Append and Prune run under one cross-process lock (store.PersistAndPrune)
	// so a concurrent `dsd health --persist` invocation can't race this
	// store's rename against our append and silently lose an entry.
	if err := store.PersistAndPrune(ctx, path, cur, snap.Hostname, defaultMaxHistory); err != nil {
		fmt.Fprintf(os.Stderr, "store: %v\n", err)
		return
	}

	if len(prior) == 0 {
		return // first ever run — nothing to diff against
	}
	printPersistDrift(prior[0], cur)
}

// printPersistDrift writes a one-line drift summary to stderr when check
// statuses changed since the previous persisted run.
func printPersistDrift(prev, cur store.Entry) {
	changes := store.DiffChecks(prev, cur)
	if len(changes) == 0 {
		return
	}
	ago := cur.Timestamp.Sub(prev.Timestamp).Round(time.Minute)
	const show = 3
	parts := make([]string, 0, show)
	for i, c := range changes {
		if i >= show {
			break
		}
		before := c.Before
		if before == "" {
			before = "new"
		}
		after := c.After
		if after == "" {
			after = "gone"
		}
		parts = append(parts, c.Name+" "+before+"→"+after)
	}
	summary := strings.Join(parts, " · ")
	if len(changes) > show {
		summary += fmt.Sprintf(" · +%d more", len(changes)-show)
	}
	fmt.Fprintf(os.Stderr, "persist: %d change(s) since last run (%s ago) — %s\n",
		len(changes), ago, summary)
}

// writeHealthReports handles --report/--report-html: write shareable report
// file(s). CVE data is collected once (runs quickly, same package manager)
// and fed to both renderers.
func writeHealthReports(ctx context.Context, reportFlag, reportHTMLFlag bool, snap *baseline.Snapshot, insights []models.Insight, elapsed time.Duration, noticeW io.Writer) {
	if (!reportFlag && !reportHTMLFlag) || snap == nil {
		return
	}
	cveData := collectors.ScanAllCVEs(ctx)
	if reportFlag {
		if path, err := render.GenerateReport(snap, insights, elapsed, cveData); err != nil {
			fmt.Fprintf(os.Stderr, "report: %v\n", err)
		} else {
			fmt.Fprintf(noticeW, "\n📄 Report saved: %s\n", path)
		}
	}
	if reportHTMLFlag {
		if path, err := render.GenerateHTMLReport(snap, insights, elapsed, cveData); err != nil {
			fmt.Fprintf(os.Stderr, "report: %v\n", err)
		} else {
			fmt.Fprintf(noticeW, "\n📄 HTML report saved: %s\n", path)
		}
	}
}

// applyHealthPolicyGate is the policy CI gate — override exit code based on
// deny rules. Default (no policy): exit 1 on WARN, 2 on CRIT (already from
// PrintSummary). With policy deny:[WARN]: exit non-zero on any WARN or CRIT.
func applyHealthPolicyGate(policy *analysis.PolicyFile, policyPath string, mode output.OutputMode, insights []models.Insight, exitCode int) int {
	if policy == nil {
		return exitCode
	}
	for _, ins := range insights {
		if analysis.PolicyDeniesLevel(policy, ins.Level) && exitCode == 0 {
			exitCode = 1
		}
	}
	if policyPath != "" && mode == output.ModeHuman {
		fmt.Fprintf(os.Stderr, "\n── policy: %s ──\n", policyPath)
	}
	return exitCode
}

// printHealthFooter prints the trailing footer shared by every interactive
// run: an optional QR code, the passive update nudge, tips/milestones, and
// the timing line (always last, after tips, so it's the final line seen).
func printHealthFooter(mode output.OutputMode, qrFlag bool, state *tips.State, elapsed time.Duration) {
	// --qr: show QR code for share URL (shareURL stub until --share is implemented)
	if qrFlag {
		shareURL := ""
		_ = output.PrintQRCode(shareURL, mode)
	}

	// Passive "newer version available" nudge — interactive runs only, reads a
	// 24h cache (no network in the hot path beyond a bounded one-off refresh),
	// silenced by DSD_NO_UPDATE_CHECK or DSD_OFFLINE. Never affects exit code or
	// output data.
	if mode == output.ModeHuman {
		if line := selfupdate.MaybeNudge(version.Version); line != "" {
			fmt.Println(line)
		}
	}

	if state != nil {
		tips.MaybePrintMilestone(state, mode)
		tips.MaybePrintTip(state, mode)
		tips.MaybePrintChangelog(state, mode, version.Version)
		if state.CommandCounts == nil {
			state.CommandCounts = make(map[string]int)
		}
		state.CommandCounts["health"]++
		_ = state.Save()
	}

	// Print timing last — after tips so it is always the final line the operator sees.
	// Plain mode also prints here; JSON/YAML have timing embedded in their payload.
	if elapsed > 0 {
		switch mode {
		case output.ModeHuman:
			fmt.Fprintln(os.Stdout, render.StyleDim.Render(fmt.Sprintf("done in %.1fs", elapsed.Seconds())))
		case output.ModePlain:
			fmt.Fprintf(os.Stdout, "done in %.1fs\n", elapsed.Seconds())
		}
	}
}

// healthOutputMode determines the output mode from cmd flags, downgrading a
// human terminal to plain for --nagios/--prometheus (single-line output) or
// --blob (the emitted block must stay clean to copy, no progress/banner).
func healthOutputMode(cmd *cobra.Command) output.OutputMode {
	plain, _ := cmd.Flags().GetBool("plain")
	jsonOut, _ := cmd.Flags().GetBool("json")
	yamlOut, _ := cmd.Flags().GetBool("yaml")
	blobFlag, _ := cmd.Flags().GetBool("blob")
	outputFmt := ""
	switch {
	case jsonOut:
		outputFmt = "json"
	case yamlOut:
		outputFmt = "yaml"
	case blobFlag:
		outputFmt = "json"
	}
	mode := output.DetectMode(plain, false, outputFmt)
	nagiosFlag, _ := cmd.Flags().GetBool("nagios")
	promFlag, _ := cmd.Flags().GetBool("prometheus")
	if (nagiosFlag || promFlag) && mode == output.ModeHuman {
		mode = output.ModePlain
	}
	return mode
}

// saveBaselineOrWarn saves snap and, on failure, surfaces the error to stderr
// instead of swallowing it. Baseline persistence is best-effort — it must
// never change dsd's exit code, which is derived solely from insight severity
// — but a silent failure here is exactly the fail-open shape KV-HOME-FAILOPEN-*
// used to hide: with $HOME unresolvable, SaveBaseline now correctly refuses to
// write rather than falling back to a CWD-relative path, and that refusal
// must be visible to the operator (e.g. `dsd health --diff` will otherwise
// mysteriously never have a previous baseline to diff against).
func saveBaselineOrWarn(snap *baseline.Snapshot) {
	if err := baseline.SaveBaseline(snap); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not save baseline: %v\n", err)
	}
}

// printHealthResults renders the interactive verdict (banner, correlations,
// main output, diff notice, summary, explain/fix) and saves the baseline,
// returning the exit code and the writer subsequent notices should use (stderr
// in machine modes, so JSON/YAML stdout stays a single parseable document).
func printHealthResults(cmd *cobra.Command, ctrCtx platform.ContainerContext, mode output.OutputMode, results []runner.Result, insights []models.Insight, snap *baseline.Snapshot, elapsed time.Duration, deepFlag bool) (exitCode int, noticeW io.Writer) { // NOSONAR — render dispatcher; all params are distinct required context, not reducible without a struct churn
	// C1: zero results means no collector ran at all — not a clean host.
	// buildHealthCollectors always registers a fixed base set, so this is
	// defensive (nothing upstream mechanically guarantees results is
	// nonempty), not a live path today. Exit 3 (UNKNOWN): a run that
	// determined nothing must never read as OK.
	if len(results) == 0 {
		noticeW = os.Stdout
		if mode == output.ModeJSON || mode == output.ModeYAML {
			noticeW = os.Stderr
		}
		fmt.Fprintln(os.Stderr, "dsd: no collectors ran — nothing could be determined")
		return 3, noticeW
	}
	renderer := render.NewRenderer(mode).SetCoverageFrom(snap)
	hostRootFlag, _ := cmd.Flags().GetBool("host-root")
	if ctrCtx.InContainer && !hostRootFlag {
		renderer.PrintContainerBanner(ctrCtx)
	}
	correlations := analysis.CorrelateDeep(insights, extractOOM(results), extractDocker(results), extractIO(results), extractSysctl(results), extractCPU(results), extractHealthDeep(results))
	layeredFlag, _ := cmd.Flags().GetBool("layered")
	checksTotal := 0
	if snap != nil {
		checksTotal = len(snap.Checks)
	}
	renderErr := printHealthMainOutput(renderer, mode, results, insights, correlations, healthRenderOpts{Layered: layeredFlag, Deep: deepFlag, ChecksTotal: checksTotal})
	if renderErr != nil {
		fmt.Fprintf(os.Stderr, "dsd: could not write the report: %v\n", renderErr)
	}

	// In machine modes (JSON/YAML) stdout must stay a single document, so route
	// the diff and the report notice to stderr instead of corrupting it.
	machineMode := mode == output.ModeJSON || mode == output.ModeYAML
	noticeW = os.Stdout
	if machineMode {
		noticeW = os.Stderr
	}

	diffFlag, _ := cmd.Flags().GetBool("diff")
	printHealthDiffNotice(noticeW, diffFlag, snap, mode)

	exitCode = renderer.PrintSummary(insights, elapsed)
	if explainFlag, _ := cmd.Flags().GetBool("explain"); explainFlag {
		printHealthExplanations(insights, mode)
	}
	if fixFlag, _ := cmd.Flags().GetBool("fix"); fixFlag {
		printHealthFixes(insights, mode)
	}
	saveBaselineOrWarn(snap)
	if renderErr != nil {
		exitCode = 3 // no verdict could be delivered
	}
	return exitCode, noticeW
}

// healthRenderOpts carries the display switches for printHealthMainOutput.
type healthRenderOpts struct {
	Layered     bool // --layered: group the report by layer
	Deep        bool // --deep: add top processes with cgroup scope
	ChecksTotal int  // number of checks run, for the top-catch line
}

// printHealthMainOutput renders the primary `dsd health` output: JSON/YAML as
// a single machine-readable document, or the interactive/plain renderer with
// correlations and (in --deep mode) top processes by cgroup scope. A JSON or YAML
// render error is returned, never swallowed: nothing was written to stdout.
func printHealthMainOutput(renderer *render.Renderer, mode output.OutputMode, results []runner.Result, insights []models.Insight, correlations []analysis.Correlation, opts healthRenderOpts) error {
	layeredFlag, deepFlag, checksTotal := opts.Layered, opts.Deep, opts.ChecksTotal
	switch mode {
	case output.ModeJSON:
		data, err := render.RenderJSON(results, insights)
		if err != nil {
			return fmt.Errorf("json: %w", err)
		}
		_, _ = os.Stdout.Write(data)
	case output.ModeYAML:
		data, err := render.RenderYAML(results, insights)
		if err != nil {
			return fmt.Errorf("yaml: %w", err)
		}
		_, _ = os.Stdout.Write(data)
	default:
		if layeredFlag {
			renderer.PrintAllLayered(results, insights)
		} else {
			renderer.PrintAll(results, insights)
		}
		renderer.PrintCorrelations(correlations)
		// Deep mode: show top processes with cgroup scope
		if deepFlag {
			printTopProcsWithCgroup(results, mode)
			printTopCPUProcsWithCgroup(results, mode)
			printCgroupUnits(results, mode)
		}
		// Top catch: the single most salient finding, right before the
		// summary block PrintSummary prints next (see printHealthResults).
		renderer.PrintTopCatch(insights, correlations, checksTotal)
	}
	return nil
}

// printHealthDiffNotice handles --diff: print what changed since the previous
// baseline, or an informational notice when there is no baseline yet.
func printHealthDiffNotice(w io.Writer, diffFlag bool, snap *baseline.Snapshot, mode output.OutputMode) {
	if !diffFlag {
		return
	}
	prev, err := baseline.LoadBaseline("")
	if err == nil {
		_ = render.PrintDiff(w, prev, snap, mode)
		return
	}
	fmt.Fprintln(os.Stderr, diffBaselineNotice(err))
}

// diffBaselineNotice words why --diff has nothing to compare against. A baseline
// that does not exist yet is the normal first run; one that exists but cannot be
// read or parsed is not "absent" and the error is shown, because this run is
// about to overwrite it (saveBaselineOrWarn).
func diffBaselineNotice(err error) string {
	if errors.Is(err, os.ErrNotExist) {
		return "ℹ️  No previous baseline. Run dsd health again to enable --diff."
	}
	return fmt.Sprintf("⚠️  Could not read the previous baseline, so --diff has nothing to compare: %v\n"+
		"   This run will replace it. To keep the damaged file for inspection, copy it from ~/.dsd/baselines/ before running dsd health again.", err)
}

// handleNagiosMode emits a single monitoring-plugin status line and exits with
// the mapped code (0/1/2), suppressing all normal rendering. handled is false
// when --nagios wasn't set, so the caller falls through to the next mode.
func handleNagiosMode(nagiosFlag bool, results []runner.Result, insights []models.Insight, snap *baseline.Snapshot) (handled bool, err error) {
	if !nagiosFlag {
		return false, nil
	}
	line, code := render.NagiosLine(results, insights)
	fmt.Println(line)
	saveBaselineOrWarn(snap)
	if code > 0 {
		os.Exit(code)
	}
	return true, nil
}

// handlePrometheusMode emits Prometheus exposition metrics and exits 0 — the
// health state lives in the metric values, not the exit code (textfile
// collectors expect success).
func handlePrometheusMode(promFlag bool, results []runner.Result, insights []models.Insight, snap *baseline.Snapshot) (handled bool, err error) {
	if !promFlag {
		return false, nil
	}
	fmt.Print(render.PrometheusMetrics(results, insights))
	saveBaselineOrWarn(snap)
	return true, nil
}

// handleBlobMode emits a compact, copy-pasteable encoded report (network-
// optional). stdout gets only the block (so `--out` / a pipe captures it
// cleanly); the human instructions go to stderr.
func handleBlobMode(blobFlag bool, results []runner.Result, insights []models.Insight, snap *baseline.Snapshot) (handled bool, err error) {
	if !blobFlag {
		return false, nil
	}
	data, err := render.RenderJSON(results, insights)
	if err != nil {
		return true, fmt.Errorf("blob: %w", err)
	}
	fmt.Print(share.Encode(data))
	fmt.Fprintln(os.Stderr, "\n↑ Copy the whole block above (including the BEGIN/END lines) and send it to support.")
	fmt.Fprintln(os.Stderr, "  They turn it back into a readable report with:  dsd decode   (paste it, or `dsd decode file.txt`)")
	fmt.Fprintln(os.Stderr, "  Note: the block is compressed + encoded, NOT encrypted or redacted — it contains this host's")
	fmt.Fprintln(os.Stderr, "  name, addresses, and open ports. Send it through a trusted channel; don't post it publicly.")
	saveBaselineOrWarn(snap)
	return true, nil
}

// handleWeeklyMode reads state.json only (no health collection needed) and
// prints the weekly usage report.
func handleWeeklyMode(weeklyFlag bool) (handled bool, err error) {
	if !weeklyFlag {
		return false, nil
	}
	weeklyState, _ := tips.LoadState()
	if weeklyState == nil || weeklyState.TotalRuns < 7 {
		fmt.Println("ℹ️  Not enough data yet. Run dsd health for 7+ days first.")
		return true, nil
	}
	fmt.Println(render.RenderWeekly(weeklyState, "weekly"))
	return true, nil
}

// handlePostMortemMode prints the post-mortem for the given incident ID.
// handled is false when --post-mortem wasn't set.
func handlePostMortemMode(pmFlag string, snap *baseline.Snapshot, insights []models.Insight, mode output.OutputMode) (handled bool, err error) {
	if pmFlag == "" {
		return false, nil
	}
	fmt.Println(render.RenderPostMortem(pmFlag, snap, insights, mode))
	saveBaselineOrWarn(snap)
	return true, nil
}

func runHealthOnce(ctx context.Context, ctrCtx platform.ContainerContext, cloudEnv platform.CloudEnvironment, profile platform.Profile, mode output.OutputMode, opts healthRunOpts, policy *analysis.PolicyFile) ([]runner.Result, []models.Insight, *baseline.Snapshot, time.Duration) {
	cols, absent := buildHealthRegistry(ctrCtx, profile, opts)
	p := output.NewCommandProgress("System health", 5*time.Second, mode, len(cols))
	p.Start()
	defer p.Done()

	var results []runner.Result
	for r := range runner.RunAll(ctx, toRunnerCols(cols)) {
		p.Step(r.Name)
		results = append(results, r)
	}
	// Probe-gated collectors the probe left out, so coverage can count them as not
	// applicable (they stay out of checks[] like any other not-applicable one).
	results = append(results, absentResults(results, absent)...)
	if opts.DiskHistory {
		attachDiskHistory(results, time.Now())
	}

	thresh := analysis.DefaultThresholds(cloudEnv)
	if ctrCtx.InContainer {
		analysis.ApplyContainerThresholds(&thresh)
	}
	thresh = analysis.ApplyPolicy(thresh, policy)
	insights := analysis.ApplyThresholds(results, thresh, cloudEnv, ctrCtx)
	if !opts.Terse {
		insights = drilldown.PopulateAll(ctx, insights, results)
	}
	snap := render.NewSnapshot(results, insights)
	return results, insights, snap, p.Elapsed()
}

func runWatch(ctx context.Context, interval time.Duration, ctrCtx platform.ContainerContext, cloudEnv platform.CloudEnvironment, profile platform.Profile, mode output.OutputMode) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	startCountdown := func(cancelCh <-chan struct{}) {
		if mode != output.ModeHuman {
			return
		}
		countTicker := time.NewTicker(1 * time.Second)
		defer countTicker.Stop()
		remaining := interval
		for {
			select {
			case <-cancelCh:
				fmt.Print("\r\033[K") // clear countdown line before next run
				return
			case <-countTicker.C:
				remaining -= time.Second
				if remaining < 0 {
					remaining = 0
				}
				fmt.Printf("\r  ↻ next refresh in %ds   ", int(remaining.Seconds()))
			}
		}
	}

	var prev []models.Insight
	hasPrev := false
	run := func() {
		if mode == output.ModeHuman {
			fmt.Print("\033[H\033[2J") // clear screen + move cursor to top
		}
		results, insights, _, _ := runHealthOnce(ctx, ctrCtx, cloudEnv, profile, mode, healthRunOpts{}, nil)
		renderer := render.NewRenderer(mode)
		fmt.Printf("\n── %s ──\n", time.Now().Format("2006-01-02 15:04:05"))
		renderer.PrintAll(results, insights)
		renderer.PrintSummary(insights, 0) //nolint:errcheck
		// Surface the delta from the previous tick (skipped on the first render,
		// when there is no baseline to compare against).
		if hasPrev {
			added, resolved, changed := render.InsightChanges(prev, insights)
			render.PrintInsightChanges(os.Stdout, added, resolved, changed, mode)
		}
		prev = insights
		hasPrev = true
	}

	run()
	cancelCh := make(chan struct{})
	go startCountdown(cancelCh)

	for {
		select {
		case <-ctx.Done():
			close(cancelCh)
			return nil
		case <-ticker.C:
			close(cancelCh)
			cancelCh = make(chan struct{})
			run()
			go startCountdown(cancelCh)
		}
	}
}

// loadPolicyIfSet loads a policy file when path is non-empty.
// Returns nil policy (no error) when path is empty.
func loadPolicyIfSet(path string) (*analysis.PolicyFile, error) {
	if path == "" {
		return nil, nil
	}
	p, err := analysis.LoadPolicy(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dsd: policy error: %v\n", err)
		return nil, err
	}
	return p, nil
}

// buildHealthCollectors is buildHealthRegistry without the collectors that were
// left out.
func buildHealthCollectors(ctrCtx platform.ContainerContext, profile platform.Profile, opts healthRunOpts) []collectors.Collector {
	cols, _ := buildHealthRegistry(ctrCtx, profile, opts)
	return cols
}

// buildHealthRegistry returns the collectors to run and, for every probe-gated
// collector whose probe found nothing, the name and why: they never run, but
// they are real "not applicable" answers (no InfiniBand, no GPU, not a cloud VM)
// that runHealthOnce reports instead of leaving them invisible.
func buildHealthRegistry(ctrCtx platform.ContainerContext, profile platform.Profile, opts healthRunOpts) ([]collectors.Collector, []absentCollector) { //nolint:funlen,cyclop // NOSONAR — flat collector registry; CC is entry count, not branch depth
	var reg healthRegistry
	cols := []collectors.Collector{
		collectors.NewCPUCollector(ctrCtx),
		collectors.NewMemoryCollector(ctrCtx),
		collectors.NewDiskCollector(ctrCtx),
		collectors.NewSwapCollector(ctrCtx),
		collectors.NewIOCollector(),
		collectors.NewClockCollector(),
		collectors.NewFDLimitsCollector(),
		collectors.NewProcessesCollector(),
		collectors.NewSystemdCollector(),
		collectors.NewDBusCollector(), // Tier-0: D-Bus failure cascades to all IPC-dependent services
		collectors.NewSysctlCollector(),
		collectors.NewKernelSecurityCollector(),
		collectors.NewEntropyCollector(),
		collectors.NewLogsCollectorWithProfile(profile),
		collectors.NewSecurityCollectorWithProfile(profile),
	}
	// Network — in deep mode use NetworkDeepCollector so the deep TCP counters
	// (TIME_WAIT, SYN-retrans, conntrack, gateway jitter) are gathered and judged
	// by checkNetwork — it already reads these fields zero-value-safe (comment at
	// heuristics_network.go: "only populated when NetworkDeepCollector is used"),
	// they were just never collected in `dsd health`, only `dsd net deep`.
	if opts.IncludeDeep {
		cols = append(cols, collectors.NewNetworkDeepCollector())
	} else {
		cols = append(cols, collectors.NewNetworkCollector())
	}
	// SUSE-specific collectors — only on SUSE/openSUSE hosts
	cols = reg.gate(cols, collectors.IsSUSEHost(), collectors.NewSnapperCollector())
	// Subscription check — any enterprise Linux with a subscription manager
	cols = reg.gate(cols, collectors.HasSubscriptionManager(), collectors.NewSUSEConnectCollector())
	if opts.IncludePackages && !opts.IncludeDeep {
		// Fast package check — security advisory summary (no integrity scan)
		cols = append(cols, collectors.NewPackagesCollector())
	}
	cols = append(cols,
		collectors.NewThermalCollectorWithContext(ctrCtx.InContainer),
		collectors.NewBatteryCollector(),
		collectors.NewLaunchdCollector(),
		collectors.NewNVMeCollector(),
	)
	// Storage HA — only register when technology is present on this host
	cols = reg.gate(cols, collectors.IsRAIDPresent(), collectors.NewRAIDCollector())
	cols = reg.gate(cols, collectors.IsZFSPresent(), collectors.NewZFSCollector())
	cols = reg.gate(cols, collectors.IsLVMPresent(), collectors.NewLVMCollector())
	cols = reg.gate(cols, collectors.IsDRBDPresent(), collectors.NewDRBDCollector())
	cols = reg.gate(cols, collectors.IsPVEHost(), collectors.NewPVECollector())
	// Bonding / LACP
	cols = reg.gate(cols, collectors.IsBondingPresent(), collectors.NewBondingCollector())
	// IPMI / BMC sensors
	cols = reg.gate(cols, collectors.IsIPMIPresent(), collectors.NewIPMICollector())
	// OOM killer events — always collected (reads journal, never root-only)
	cols = append(cols, collectors.NewOOMCollector())
	// ARM Memory Tagging Extension fault-visibility posture + crash decoder
	cols = reg.gatePlatform(cols, collectors.IsMTEAvailable(), collectors.NewMTECollector())
	// Fibre Channel HBA
	cols = reg.gate(cols, collectors.IsHBAPresent(), collectors.NewHBACollector())
	// cgroup v2 PSI pressure
	cols = reg.gatePlatform(cols, collectors.IsPSIAvailable(), collectors.NewPressureCollector())
	// Memory-limited containers, VM scopes and services (cgroup v2; hidden elsewhere)
	cols = append(cols, collectors.NewCgroupMemoryCollector())
	// DM-MPIO multipath
	cols = reg.gate(cols, collectors.IsMultipathPresent(), collectors.NewMultipathCollector())
	// Hardware RAID controllers (MegaRAID/PERC via storcli/perccli, HPE via ssacli)
	cols = reg.gate(cols, collectors.IsHWRaidPresent(), collectors.NewHWRaidCollector())
	// Medium priority: Ceph, Firewall, Auth, CloudMeta, Auditd
	cols = reg.gate(cols, collectors.IsCephPresent(), collectors.NewCephCollector())
	cols = append(cols, collectors.NewFirewallCollector())
	cols = append(cols, collectors.NewAuthCollector())
	cols = reg.gate(cols, collectors.IsCloudInstance(), collectors.NewCloudMetaCollector())
	// cloud-init — gate on the CLI / runtime status file (zero-cost otherwise).
	// Generic to every cloud-init platform, so gated independently of IsCloudInstance.
	cols = reg.gate(cols, collectors.CloudInitAvailable(), collectors.NewCloudInitCollector())
	// RHEL/Oracle-family maintenance & patch-effectiveness checks. Each gates on its
	// own subsystem (kdump.service / tuned / rpm / Ksplice), so all stay silent on
	// hosts that don't run them.
	cols = reg.gate(cols, collectors.KdumpAvailable(), collectors.NewKdumpCollector(ctrCtx))
	cols = reg.gate(cols, collectors.TunedAvailable(), collectors.NewTunedCollector())
	cols = reg.gate(cols, collectors.KernelPatchAvailable(), collectors.NewKernelPatchCollector(ctrCtx))
	cols = reg.gate(cols, collectors.KspliceAvailable(), collectors.NewKspliceCollector(ctrCtx))
	cols = reg.gate(cols, collectors.ServiceRestartAvailable(), collectors.NewServiceRestartCollector())
	cols = reg.gate(cols, collectors.KernelRetentionAvailable(), collectors.NewKernelRetentionCollector(ctrCtx))
	cols = reg.gate(cols, collectors.LivePatchAvailable(), collectors.NewLivePatchCollector(ctrCtx))
	cols = reg.gate(cols, collectors.TransactionalAvailable(), collectors.NewTransactionalCollector(ctrCtx))
	// VMware guest config — gate on DMI vendor (silent on every non-VMware host).
	cols = reg.gate(cols, collectors.VMwareGuestAvailable(), collectors.NewVMwareCollector())
	// systemd-networkd config-file permission audit — gate on config files being
	// present (the collector confirms networkd is the active manager). Catches the
	// Photon footgun where a 0600 .network file is silently ignored → no network.
	cols = reg.gate(cols, collectors.NetworkdAvailable(), collectors.NewNetworkdConfigCollector())
	// /etc/fstab UUID/PARTUUID drift — gate on /etc/fstab present. Catches the
	// cloned-VM / replaced-disk boot failure where fstab names an old filesystem id.
	cols = reg.gate(cols, collectors.FstabAvailable(), collectors.NewFstabDriftCollector())
	// Unexpected read-only root (errors=remount-ro trip / failed fsck). Self-guarding
	// against immutable distros; emits a row only on the fault.
	cols = append(cols, collectors.NewRootFSCollector())
	// QEMU/KVM (Proxmox/oVirt/libvirt) guest config — gate on DMI vendor (QEMU).
	// Silent on bare metal, VMware, and the clouds (which carry their own vendors).
	cols = reg.gate(cols, collectors.KVMGuestAvailable(), collectors.NewKVMGuestCollector())
	// EC2 guest deep checks — gate on DMI vendor (silent on every non-EC2 host).
	cols = reg.gate(cols, collectors.AWSGuestAvailable(), collectors.NewAWSCollector())
	// Azure guest deep checks — gate on DMI asset tag (silent on every non-Azure host).
	cols = reg.gate(cols, collectors.AzureGuestAvailable(), collectors.NewAzureCollector())
	// GCP guest deep checks — gate on DMI product name (silent on every non-GCP host).
	cols = reg.gate(cols, collectors.GCPGuestAvailable(), collectors.NewGCPCollector())
	// OCI guest deep checks — gate on DMI chassis asset tag (silent on every non-OCI host).
	cols = reg.gate(cols, collectors.OCIGuestAvailable(), collectors.NewOCICollector())
	// Prior-boot forensics — gate on a readable cross-boot source (journal or wtmp).
	// Quiet when the prior boot was clean; loud when it was unclean / unmeasurable.
	cols = reg.gate(cols, collectors.PostBootAvailable(), collectors.NewPostBootCollector())
	cols = reg.gate(cols, collectors.IsAuditdPresent(), collectors.NewAuditCollector())
	// Low priority: NUMA, VLAN, iSCSI, InfiniBand, SR-IOV, Nspawn
	cols = reg.gate(cols, collectors.IsNUMAPresent(), collectors.NewNUMACollector())
	cols = reg.gate(cols, collectors.IsVLANPresent(), collectors.NewVLANCollector())
	cols = reg.gate(cols, collectors.IsISCSIPresent(), collectors.NewISCSICollector())
	cols = reg.gate(cols, collectors.IsInfiniBandPresent(), collectors.NewInfiniBandCollector())
	cols = reg.gate(cols, collectors.IsSRIOVPresent(), collectors.NewSRIOVCollector())
	cols = reg.gate(cols, collectors.IsNspawnPresent(), collectors.NewNspawnCollector())
	// Docker/Podman — gate on socket availability (no root required for detection).
	// Also include when Podman quadlets are present: those are systemd-managed and
	// invisible to the socket, so a socket-inactive quadlet host must still be checked.
	// In deep mode also enable Deep for the log-driver check (per-container unbounded
	// json-file logging) — otherwise collected only by `dsd docker --deep`.
	dockerBefore := len(cols)
	cols = appendDockerCollector(cols, profile, opts.IncludeDeep)
	if len(cols) == dockerBefore {
		reg.absent = append(reg.absent, absentCollector{Name: collectors.NewDockerCollectorWithProfile(profile).Name(), Reason: models.ReasonNotPresent})
	}
	// Containerd standalone — only when containerd socket is present AND no k8s layer.
	// When kubelet is active, dsd k8s already covers containerd via its OS-layer checks.
	cols = reg.gate(cols, collectors.ContainerdAvailable() && !collectors.K8sAvailable(), collectors.NewContainerdCollector())
	// PostgreSQL — gate on a reachable local Postgres socket (silent otherwise).
	cols = reg.gate(cols, collectors.PostgresAvailable(), collectors.NewPostgresCollector())
	// MySQL / MariaDB — gate on a reachable local socket (silent otherwise).
	cols = reg.gate(cols, collectors.MySQLAvailable(), collectors.NewMySQLCollector())
	// Redis / Valkey — gate on a server that answers PING (silent otherwise).
	cols = reg.gate(cols, collectors.RedisAvailable(), collectors.NewRedisCollector())
	// Memcached — gate on a server answering the memcached protocol on 11211.
	cols = reg.gate(cols, collectors.MemcachedAvailable(), collectors.NewMemcachedCollector())
	// nginx — gate on a running nginx process (silent otherwise).
	cols = reg.gate(cols, collectors.NginxAvailable(), collectors.NewNginxCollector())
	// Apache httpd — gate on a running httpd/apache2 process.
	cols = reg.gate(cols, collectors.ApacheAvailable(), collectors.NewApacheCollector())
	// HAProxy — gate on a running haproxy process.
	cols = reg.gate(cols, collectors.HAProxyAvailable(), collectors.NewHAProxyCollector())
	// RabbitMQ — gate on the AMQP port up + the rabbitmq CLI present.
	cols = reg.gate(cols, collectors.RabbitMQAvailable(), collectors.NewRabbitMQCollector())
	// Elasticsearch / OpenSearch — gate on the HTTP API (9200) answering.
	cols = reg.gate(cols, collectors.ElasticsearchAvailable(), collectors.NewElasticsearchCollector())
	// MongoDB — gate on the mongo port up + the mongo shell present.
	cols = reg.gate(cols, collectors.MongoDBAvailable(), collectors.NewMongoDBCollector())
	// Kafka — gate on the broker port (9092) up + a kafka CLI present.
	cols = reg.gate(cols, collectors.KafkaAvailable(), collectors.NewKafkaCollector())
	// Vault — gate on port 8200 accepting connections or the vault binary on PATH.
	cols = reg.gate(cols, collectors.VaultAvailable(), collectors.NewVaultCollector())
	// Prometheus — gate on the HTTP API (9090) answering as Prometheus.
	cols = reg.gate(cols, collectors.PrometheusAvailable(), collectors.NewPrometheusCollector())
	// Alertmanager — gate on the HTTP API (9093) answering as Alertmanager.
	cols = reg.gate(cols, collectors.AlertmanagerAvailable(), collectors.NewAlertmanagerCollector())
	// Grafana — gate on the HTTP API (3000) answering as Grafana.
	cols = reg.gate(cols, collectors.GrafanaAvailable(), collectors.NewGrafanaCollector())
	// Traefik — gate on the API (8080/80) answering as Traefik.
	cols = reg.gate(cols, collectors.TraefikAvailable(), collectors.NewTraefikCollector())
	// Envoy — gate on the admin interface (9901) answering as Envoy.
	cols = reg.gate(cols, collectors.EnvoyAvailable(), collectors.NewEnvoyCollector())
	// Kubernetes — gate on kubectl/k3s availability. In deep mode use the deep
	// collector so the OS-layer node diagnostics (CNI, flannel, KUBE-FORWARD,
	// ip_forward, cert expiry) are gathered and judged by checkK8sOSLayer — they were
	// otherwise collected only by `dsd k8s --deep` and never surfaced in health.
	if opts.IncludeDeep {
		cols = reg.gate(cols, collectors.K8sAvailable(), collectors.NewK8sDeepCollector())
	} else {
		cols = reg.gate(cols, collectors.K8sAvailable(), collectors.NewK8sCollector())
	}
	// Rancher management plane — gated on kubectl; silent unless the cattle-system
	// namespace exists (queried in Collect), so it costs one query on non-Rancher nodes.
	cols = reg.gate(cols, collectors.RancherAvailable(), collectors.NewRancherCollector())
	// Pacemaker/Corosync HA cluster — gated on the cluster stack being installed.
	cols = reg.gate(cols, collectors.HAAvailable(), collectors.NewHACollector())
	// KVM/libvirt — gate on virsh availability. In deep mode use the deep collector
	// so the per-VM XML config checks (emulated NIC/disk devices, missing backing
	// file) are gathered and judged — they were otherwise collected only by
	// `dsd kvm --deep` and never surfaced in health.
	if opts.IncludeDeep {
		cols = reg.gate(cols, collectors.KVMAvailable(), collectors.NewKVMDeepCollector())
	} else {
		cols = reg.gate(cols, collectors.KVMAvailable(), collectors.NewKVMCollector())
	}
	// SteamOS / Steam Deck — gate on os-release (zero cost off-SteamOS)
	cols = reg.gate(cols, collectors.SteamOSAvailable(), collectors.NewSteamOSCollector())
	// Always collected — world-readable sysfs/proc paths
	cols = append(cols, collectors.NewHugePagesCollector())
	cols = append(cols, collectors.NewSessionsCollector())
	cols = reg.gatePlatform(cols, collectors.IsCPUFreqAvailable(), collectors.NewCPUFreqCollector())
	if opts.IncludeGPU {
		// Deep mode adds PowerDPMLevel (checkGPUDevice only WARNs it under real load,
		// UtilPct >= 50 — otherwise it's collected only by `dsd gpu --deep`).
		if opts.IncludeDeep {
			cols = append(cols, collectors.NewGPUDeepCollector())
		} else {
			cols = append(cols, collectors.NewGPUCollector())
		}
	}
	if opts.IncludeTLS {
		cols = append(cols, collectors.NewTLSCollector())
	}
	if opts.IncludeDeep {
		cols = append(cols, collectors.NewHealthDeepCollector())
		// Package integrity always included in deep mode (Spec 12):
		// dpkg --audit, dnf check, missing shared libs
		cols = append(cols, collectors.NewPackagesDeepCollector())
	}
	if opts.IncludeFirmware {
		cols = append(cols, collectors.NewFirmwareCollector())
	}
	if opts.IncludeCVE {
		cols = append(cols, collectors.NewCVEHealthCollector())
	}
	return cols, reg.absent
}

func toRunnerCols(cols []collectors.Collector) []runner.Collector {
	out := make([]runner.Collector, len(cols))
	for i, c := range cols {
		out[i] = c
	}
	return out
}

// printTopProcsWithCgroup shows top memory consumers with cgroup scope labels
// in dsd health deep output.
func printTopProcsWithCgroup(results []runner.Result, _ output.OutputMode) {
	for _, r := range results {
		deep, ok := r.Data.(*models.HealthDeepInfo)
		if !ok || deep == nil || len(deep.TopProcs) == 0 {
			continue
		}
		fmt.Printf("\n[Top processes — cgroup context]\n")
		if deep.TopProcsNeedsRoot {
			fmt.Printf("  (partial process visibility — run as root for a complete list)\n")
		}
		fmt.Printf("  %-6s  %-5s  %-20s  %s\n", "PID", "MEM%", "NAME", "SCOPE")
		for _, p := range deep.TopProcs {
			scope := p.CgroupScope
			if scope == "" {
				scope = "unknown"
			}
			// PID name and cgroup scope both come from /proc, which is
			// attacker-influenced (a process can name itself anything) — strip
			// control bytes before they reach the terminal.
			name := output.SanitizeControl(truncateStr(p.Name, 20))
			scope = output.SanitizeControl(scope)
			fmt.Printf("  %-6d  %4.1f%%  %-20s  %s\n",
				p.PID, p.MemPct, name, scope)
		}
		return
	}
}

// printTopCPUProcsWithCgroup shows top CPU consumers with cgroup scope labels
// in dsd health deep output, mirroring printTopProcsWithCgroup for memory.
func printTopCPUProcsWithCgroup(results []runner.Result, _ output.OutputMode) {
	for _, r := range results {
		deep, ok := r.Data.(*models.HealthDeepInfo)
		if !ok || deep == nil || len(deep.TopCPUProcs) == 0 {
			continue
		}
		fmt.Printf("\n[Top processes — CPU, cgroup context]\n")
		if deep.TopCPUProcsNeedsRoot {
			fmt.Printf("  (partial process visibility — run as root for a complete list)\n")
		}
		fmt.Printf("  %-6s  %-6s  %-20s  %s\n", "PID", "CPU%", "NAME", "SCOPE")
		for _, p := range deep.TopCPUProcs {
			scope := p.CgroupScope
			if scope == "" {
				scope = "unknown"
			}
			// p.Name comes from /proc/PID/comm, attacker-settable the same
			// way (Finding: internal-collectors-15-04); scope comes from
			// /proc/PID/cgroup, attacker-influenced too.
			name := output.SanitizeControl(truncateStr(p.Name, 20))
			scope = output.SanitizeControl(scope)
			fmt.Printf("  %-6d  %5.1f%%  %-20s  %s\n",
				p.PID, p.CPUPct, name, scope)
		}
		return
	}
}

// printCgroupUnits shows the per-service/per-container cgroup drill-down
// (systemd units and Docker/Podman containers crossing the "significant
// usage" bar) in dsd health deep output, mirroring the two process-list
// print functions above.
func printCgroupUnits(results []runner.Result, _ output.OutputMode) {
	for _, r := range results {
		deep, ok := r.Data.(*models.HealthDeepInfo)
		if !ok || deep == nil || deep.Cgroup == nil || len(deep.Cgroup.Units) == 0 {
			continue
		}
		fmt.Printf("\n[Cgroups — per-unit resource summary]\n")
		fmt.Printf("  %-28s  %-6s  %-14s  %s\n", "NAME", "CPU%", "MEM", "SCOPE")
		for _, u := range deep.Cgroup.Units {
			mem := fmt.Sprintf("%.0fMB", u.MemCurrentMB)
			if u.HasMemLimit {
				mem = fmt.Sprintf("%.0f/%.0fMB", u.MemCurrentMB, u.MemLimitMB)
			}
			scope := u.ParentSlice
			if u.IsContainer {
				scope = "container"
			}
			fmt.Printf("  %-28s  %5.1f%%  %-14s  %s\n",
				truncateStr(u.Name, 28), u.CPUPct, mem, scope)
		}
		return
	}
}

// extractOOM type-asserts *models.OOMInfo from a runner results slice.
// Returns nil when the OOM collector was not included or returned an error.
func extractOOM(results []runner.Result) *models.OOMInfo {
	for _, r := range results {
		if r.Err == nil {
			if v, ok := r.Data.(*models.OOMInfo); ok {
				return v
			}
		}
	}
	return nil
}

// extractDocker type-asserts *models.DockerInfo from a runner results slice.
func extractDocker(results []runner.Result) *models.DockerInfo {
	for _, r := range results {
		if r.Err == nil {
			if v, ok := r.Data.(*models.DockerInfo); ok {
				return v
			}
		}
	}
	return nil
}

// extractIO type-asserts *models.IOInfo from a runner results slice.
// Returns nil when the IO collector was not included or returned an error.
func extractIO(results []runner.Result) *models.IOInfo {
	for _, r := range results {
		if r.Err == nil {
			if v, ok := r.Data.(*models.IOInfo); ok {
				return v
			}
		}
	}
	return nil
}

// extractSysctl type-asserts *models.SysctlInfo from a runner results slice.
// Returns nil when the Sysctl collector was not included or returned an error.
func extractSysctl(results []runner.Result) *models.SysctlInfo {
	for _, r := range results {
		if r.Err == nil {
			if v, ok := r.Data.(*models.SysctlInfo); ok {
				return v
			}
		}
	}
	return nil
}

// extractCPU type-asserts *models.CPUInfo from a runner results slice.
// Returns nil when the CPU collector was not included or returned an error.
func extractCPU(results []runner.Result) *models.CPUInfo {
	for _, r := range results {
		if r.Err == nil {
			if v, ok := r.Data.(*models.CPUInfo); ok {
				return v
			}
		}
	}
	return nil
}

// extractHealthDeep type-asserts *models.HealthDeepInfo from a runner results
// slice. Returns nil when deep mode was not requested or the collector errored.
func extractHealthDeep(results []runner.Result) *models.HealthDeepInfo {
	for _, r := range results {
		if r.Err == nil {
			if v, ok := r.Data.(*models.HealthDeepInfo); ok {
				return v
			}
		}
	}
	return nil
}
