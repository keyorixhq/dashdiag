package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/dashdiag/internal/collectors"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

const (
	svcSectionUserUnits   = "User units"
	svcSectionFailedUnits = "Failed units"
	svcValNone            = "none"
	svcLabelMaskedUnits   = "Masked units"
)

func init() {
	rootCmd.AddCommand(servicesCmd)
	servicesCmd.AddCommand(servicesDeepCmd)
}

var servicesCmd = &cobra.Command{
	Use:   "services",
	Short: "Check configured service endpoints",
	RunE:  runServices,
}

var servicesDeepCmd = &cobra.Command{
	Use:   "deep",
	Short: "Systemd failure diagnosis — failed units, boot offenders, journal health (~10s)",
	RunE:  runServicesDeep,
}

func runServices(cmd *cobra.Command, _ []string) error {
	ctx := context.Background()
	plain, _ := cmd.Flags().GetBool("plain")
	jsonOut, _ := cmd.Flags().GetBool("json")
	outputFmt := ""
	if jsonOut {
		outputFmt = "json"
	}
	mode := output.DetectMode(plain, false, outputFmt)

	p := output.NewCommandProgress("Service health", 10*time.Second, mode, 1)
	p.Start()
	defer p.Done()

	var result runner.Result
	for r := range runner.RunAll(ctx, []runner.Collector{collectors.NewServicesCollector()}) {
		p.Step(r.Name)
		result = r
	}

	info, ok := result.Data.(*models.ServicesInfo)
	if !ok || info == nil {
		return result.Err
	}
	recordResultSeverity([]runner.Result{result})
	if result.Err != nil {
		// A config that exists but could not be used is not "nothing configured".
		fmt.Fprintf(os.Stderr, "dsd: services not checked: %s\n", output.SanitizeControl(result.Err.Error()))
	}

	if mode == output.ModeJSON {
		data, err := json.MarshalIndent(info, "", "  ")
		if err != nil {
			return &fatalPreflightError{err: fmt.Errorf("could not write the JSON report: %w", err)}
		}
		_, _ = os.Stdout.Write(data)
		_, _ = os.Stdout.Write([]byte("\n"))
		return nil
	}

	if len(info.Results) == 0 {
		if result.Err == nil {
			printServicesEmpty(mode)
		}
		return nil
	}

	printServicesResults(info.Results, mode)
	return nil
}

func runServicesDeep(cmd *cobra.Command, _ []string) error {
	ctx := context.Background()
	plain, _ := cmd.Parent().Flags().GetBool("plain")
	jsonOut, _ := cmd.Parent().Flags().GetBool("json")
	outputFmt := ""
	if jsonOut {
		outputFmt = "json"
	}
	mode := output.DetectMode(plain, false, outputFmt)

	cols := []runner.Collector{
		collectors.NewServicesCollector(),
		collectors.NewServicesDeepCollector(),
	}
	p := output.NewCommandProgress("Services deep", 15*time.Second, mode, len(cols))
	p.Start()
	defer p.Done()

	results := make(map[string]runner.Result)
	for r := range runner.RunAll(ctx, cols) {
		p.Step(r.Name)
		results[r.Name] = r
	}

	// Port health from existing services collector
	var portResults []models.ServiceResult
	if r, ok := results["Services"]; ok {
		if info, ok := r.Data.(*models.ServicesInfo); ok && info != nil {
			portResults = info.Results
		}
	}

	// Systemd deep from new collector
	var deep *models.ServicesDeepInfo
	if r, ok := results["ServicesDeep"]; ok {
		if info, ok := r.Data.(*models.ServicesDeepInfo); ok {
			deep = info
			deep.PortResults = portResults
		}
	}
	if deep == nil {
		deep = &models.ServicesDeepInfo{PortResults: portResults, JournalHealthy: true}
	}

	deepResults := make([]runner.Result, 0, len(results))
	for _, r := range results {
		deepResults = append(deepResults, r)
	}
	recordResultSeverity(deepResults) // port checks via the shared heuristic
	// ServicesDeepInfo has no shared heuristic — its severity is rendered straight
	// from the data, so mirror the renderer's worst signals into the exit code.
	if len(deep.FailedUnits) > 0 {
		recordExitCode(2)
	}
	if !deep.JournalHealthy {
		recordExitCode(1)
	}

	if mode == output.ModeJSON {
		data, err := json.MarshalIndent(deep, "", "  ")
		if err != nil {
			return &fatalPreflightError{err: fmt.Errorf("could not write the JSON report: %w", err)}
		}
		_, _ = os.Stdout.Write(data)
		_, _ = os.Stdout.Write([]byte("\n"))
		return nil
	}

	printServicesDeep(deep, mode)
	return nil
}

// ── renderers ────────────────────────────────────────────────────────────────

func printServicesEmpty(mode output.OutputMode) {
	if mode == output.ModeHuman {
		fmt.Fprintln(os.Stdout, "ℹ️  No services configured yet.")
	} else {
		fmt.Fprintln(os.Stdout, "INFO: No services configured yet.")
	}
	fmt.Fprintln(os.Stdout, "    Add to ~/.dsd.yaml:")
	fmt.Fprintln(os.Stdout)
	fmt.Fprintln(os.Stdout, "    services:")
	fmt.Fprintln(os.Stdout, "      - name: nginx")
	fmt.Fprintln(os.Stdout, "        host: localhost")
	fmt.Fprintln(os.Stdout, "        port: 80")
	fmt.Fprintln(os.Stdout, "        protocol: http")
	fmt.Fprintln(os.Stdout)
}

func printServicesResults(results []models.ServiceResult, mode output.OutputMode) {
	for _, r := range results {
		statusKey := "ok"
		if !r.Reachable {
			statusKey = "warn"
		}
		if r.Status == "CRIT" {
			statusKey = "fail"
		}
		icon := output.StatusIcon(statusKey, mode)
		detail := fmt.Sprintf("%s:%d", r.Host, r.Port)
		if r.Reachable {
			detail += fmt.Sprintf("  %.0fms", r.LatencyMs)
			if r.StatusCode > 0 {
				detail += fmt.Sprintf("  HTTP %d", r.StatusCode)
			}
		} else if r.Error != "" {
			detail += "  " + r.Error
		}
		fmt.Printf("  %-16s %s  %s\n", r.Name, icon, detail)
	}
}

func printServicesDeep(info *models.ServicesDeepInfo, mode output.OutputMode) {
	human := mode == output.ModeHuman

	if len(info.PortResults) > 0 {
		if human {
			fmt.Fprintln(os.Stdout, "\n⚙️  Services deep")
			fmt.Fprintln(os.Stdout, "[Port health]")
		}
		printServicesResults(info.PortResults, mode)
	}

	if human {
		fmt.Fprintln(os.Stdout, "\n[Systemd health]")
	}
	printSystemdHealth(info, mode)
}

func printSystemdHealth(info *models.ServicesDeepInfo, mode output.OutputMode) {
	human := mode == output.ModeHuman

	if len(info.FailedUnits) == 0 && !info.FailedUnitsQueried {
		// systemctl couldn't be queried (non-systemd host, or it errored) — an empty
		// list means "couldn't look", not svcValNone. Don't render the green svcValNone.
		printLine(mode, "info", svcSectionFailedUnits, "not queried — systemctl unavailable (non-systemd host?)")
	} else if len(info.FailedUnits) == 0 && info.SSHDStatusUnverified {
		// A blanket-suppressed sshd@ instance's exit status couldn't be confirmed
		// benign, and no OTHER unit failed — don't claim a clean "none" when a real
		// per-connection sshd fault could be the one instance left unverified.
		printLine(mode, "info", svcSectionFailedUnits, "none confirmed, but some suppressed sshd@ instances' status is unverified")
	} else if len(info.FailedUnits) == 0 {
		printLine(mode, "ok", svcSectionFailedUnits, svcValNone)
	} else {
		printLine(mode, "fail", svcSectionFailedUnits, fmt.Sprintf("%d", len(info.FailedUnits)))
		for _, u := range info.FailedUnits {
			exitStr := ""
			if u.ExitCode != 0 {
				exitStr = fmt.Sprintf(" (exit %d)", u.ExitCode)
			}
			// Unit name/state are systemd-controlled, but LastLogLines is raw
			// journalctl output for a FAILED unit — attacker-influenced (whatever
			// the failing process wrote to stderr/journal) and must not carry raw
			// control bytes to the terminal.
			fmt.Printf("     %-40s %s%s\n", output.SanitizeControl(u.Name), output.SanitizeControl(u.SubState), exitStr)
			for _, line := range u.LastLogLines {
				if line == "" {
					continue
				}
				// LastLogLines is raw journalctl output for the failed unit —
				// a service can log attacker-influenced text verbatim
				// (Finding: internal-collectors-30-03).
				fmt.Printf("       → %s\n", truncate(output.SanitizeControl(line), 100))
			}
		}
		if info.FailedUnitsInspectTruncated {
			// Some failed units beyond the inspection cap kept only their bare
			// name/state (no journal lines or exit code) — say so, don't let the
			// truncated list read as a fully-enriched one.
			printLine(mode, "info", svcSectionFailedUnits, "log/exit-code detail truncated — too many failed units to inspect all of them")
		}
	}

	if len(info.NeedsDaemonReload) == 0 {
		printLine(mode, "ok", "Daemon-reload", "not needed")
	} else {
		printLine(mode, "warn", "Daemon-reload needed", strings.Join(info.NeedsDaemonReload, ", "))
		if human {
			fmt.Fprintln(os.Stdout, "     → systemctl daemon-reload")
		}
	}

	if len(info.MaskedUnits) == 0 && !info.MaskedUnitsQueried {
		// Same rule as Failed units: an unqueried list is "couldn't look", not none.
		printLine(mode, "info", svcLabelMaskedUnits, "not queried — systemctl error")
	} else if len(info.MaskedUnits) == 0 {
		printLine(mode, "ok", svcLabelMaskedUnits, svcValNone)
	} else {
		printLine(mode, "info", svcLabelMaskedUnits,
			fmt.Sprintf("%d: %s", len(info.MaskedUnits), strings.Join(capSlice(info.MaskedUnits, 3), ", ")))
	}

	printJournalHealth(info, mode, human)

	if len(info.BootOffenders) > 0 {
		if human {
			fmt.Fprintln(os.Stdout, "\n[Boot top offenders — real services only]")
		}
		for _, o := range info.BootOffenders {
			fmt.Printf("  %6dms  %s\n", o.DurationMs, o.Unit)
		}
	}

	// User units
	if info.UserUnits != nil {
		if !info.UserUnits.Available {
			printLine(mode, "info", svcSectionUserUnits, "no user systemd daemon running")
		} else if len(info.UserUnits.Failed) == 0 {
			printLine(mode, "ok", svcSectionUserUnits, "none failed")
		} else {
			printLine(mode, "warn", svcSectionUserUnits,
				fmt.Sprintf("%d failed", len(info.UserUnits.Failed)))
			for _, u := range info.UserUnits.Failed {
				fmt.Printf("     %s\n", output.SanitizeControl(u.Name))
				for _, line := range u.LastLogLines {
					fmt.Printf("       → %s\n", truncate(output.SanitizeControl(line), 100))
				}
			}
		}
	}

	// Next steps for failed units
	if human && len(info.FailedUnits) > 0 {
		fmt.Fprintln(os.Stdout, "\nNext:")
		for _, u := range info.FailedUnits {
			fmt.Printf("  → systemctl status %s\n", output.SanitizeControl(u.Name))
			fmt.Printf("  → journalctl -u %s -n 50 --no-pager\n", output.SanitizeControl(u.Name))
		}
	}
}

func printLine(mode output.OutputMode, level, label, value string) {
	icon := output.StatusIcon(level, mode)
	fmt.Printf("  %s  %-30s %s\n", icon, label, value)
}

// truncate shortens s to at most n runes with an ellipsis, slicing by rune (not
// byte) so a multibyte character at the boundary is never split.
func truncate(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// capSlice returns at most n elements from ss.
func capSlice(ss []string, n int) []string {
	if len(ss) <= n {
		return ss
	}
	return ss[:n]
}

// printJournalHealth renders the archived-journal verdict: corrupt, healthy, or
// (nothing proven corrupt but the archives could not be checked) not verified.
func printJournalHealth(info *models.ServicesDeepInfo, mode output.OutputMode, human bool) {
	if info.JournalHealthy && info.JournalVerifyUnverified {
		// Nothing proven corrupt, but the archived journals could not be checked.
		printLine(mode, "info", "Journal", "not verified — archived journals could not be checked (re-run with sudo)")
	} else if info.JournalHealthy {
		printLine(mode, "ok", "Journal", "healthy")
	} else {
		printLine(mode, "warn", "Journal", "corruption detected")
		if info.JournalLastValid != "" {
			fmt.Printf("     last valid: %s\n", info.JournalLastValid)
		}
		if human {
			fmt.Fprintln(os.Stdout, "     → journalctl --verify")
			fmt.Fprintln(os.Stdout, "     → journalctl --rotate && journalctl --vacuum-time=1s")
		}
	}
}
