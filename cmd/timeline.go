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
	"github.com/keyorixhq/dashdiag/internal/render"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

func init() {
	rootCmd.AddCommand(timelineCmd)
	timelineCmd.Flags().String("since", "1h", "how far back to look (e.g. 1h, 6h, 24h)")
}

var timelineCmd = &cobra.Command{
	Use:   "timeline",
	Short: "Unified incident timeline — journal errors, kernel events, load spikes",
	RunE:  runTimeline,
}

func runTimeline(cmd *cobra.Command, _ []string) error {
	ctx := context.Background()
	plain, _ := cmd.Flags().GetBool("plain")
	sinceStr, _ := cmd.Flags().GetString("since")
	since := parseSinceDuration(sinceStr)
	hours := max(int(since.Hours()), 1)
	jsonOut, _ := cmd.Flags().GetBool("json")
	mode := output.DetectMode(plain, false, "")

	// JSON mode: run silently (no progress spinner) and emit raw JSON.
	if jsonOut {
		var result runner.Result
		for r := range runner.RunAll(ctx, []runner.Collector{collectors.NewTimelineCollector(hours)}) {
			result = r
		}
		info, ok := result.Data.(*models.TimelineInfo)
		if !ok || info == nil {
			return result.Err
		}
		recordExitCode(timelineExitCode(info, os.Geteuid() == 0))
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return encodeOrFail(enc, info)
	}

	p := output.NewCommandProgress("Timeline", 20*time.Second, mode, 1)
	p.Start()
	defer p.Done()

	var result runner.Result
	for r := range runner.RunAll(ctx, []runner.Collector{collectors.NewTimelineCollector(hours)}) {
		p.Step(r.Name)
		result = r
	}

	elapsed := p.Elapsed()
	info, ok := result.Data.(*models.TimelineInfo)
	if !ok || info == nil {
		return result.Err
	}

	recordExitCode(timelineExitCode(info, os.Geteuid() == 0))
	printTimeline(info, elapsed, mode)
	return nil
}

// timelineExitCode maps a timeline to the dsd exit convention: any CRIT event
// is 2, any WARN event is 1. An event source that could not be read leaves the
// window unverified, which is 1 when running as root; for a non-root run the
// unread source is shown ("run as root?") but does not floor the code, like
// every other needs-root read.
func timelineExitCode(info *models.TimelineInfo, root bool) int {
	switch {
	case info.CritCount > 0:
		return 2
	case info.WarnCount > 0:
		return 1
	case root && (info.SourcesUnavailable || len(info.UnreadSources) > 0):
		return 1
	}
	return 0
}

func printTimeline(info *models.TimelineInfo, elapsed time.Duration, mode output.OutputMode) {
	sep := strings.Repeat("─", 64)
	timing := fmt.Sprintf(" in %.1fs", elapsed.Seconds())

	windowStr := fmt.Sprintf("%dh", info.WindowHours)
	fmt.Printf("\n⏱  Incident timeline — last %s\n", windowStr)

	// Load average header
	printTimelineLoad(info, mode)

	// Incident summary — the "what happened" story, before the detailed events
	printTimelineIncidents(info, mode)

	// Event table
	if len(info.Events) == 0 {
		if info.SourcesUnavailable {
			fmt.Printf("\n  %s  Could not read journald or the kernel log — no events shown (run as root?)\n",
				asciiOr("info", "ℹ️", mode))
		} else {
			fmt.Printf("\n  %s  No errors or warnings found in this window.\n", asciiOr("ok", iconOK, mode))
		}
	} else {
		fmt.Printf("\n  %-8s  %-8s  %-18s  %s\n", "TIME", "LEVEL", "UNIT", "MESSAGE")
		fmt.Printf("  %s\n", strings.Repeat("─", 60))
		printTimelineEvents(info.Events, mode)
	}

	fmt.Println()
	fmt.Println(sep)
	issues := info.CritCount + info.WarnCount
	partial := !info.SourcesUnavailable && len(info.UnreadSources) > 0
	if partial {
		fmt.Printf("  %s  Could not read %s — events from it are missing from this timeline (run as root?)\n",
			asciiOr("info", "ℹ️", mode), strings.Join(info.UnreadSources, " and "))
	}
	if info.SourcesUnavailable {
		// Both journald and the kernel ring buffer were unreadable — zero events here
		// means "nothing was read", not a clean timeline.
		fmt.Println(render.StyleWarn.Render(fmt.Sprintf("%s Timeline incomplete — could not read journald or the kernel log (run as root?)%s",
			asciiOr("info", "ℹ️", mode), timing)))
	} else if issues == 0 && partial {
		fmt.Println(render.StyleWarn.Render(fmt.Sprintf("%s Timeline incomplete — %s not read%s",
			asciiOr("info", "ℹ️", mode), strings.Join(info.UnreadSources, " and "), timing)))
	} else if issues == 0 {
		fmt.Println(render.StyleOK.Render(fmt.Sprintf("%s Timeline clean%s", asciiOr("ok", iconOK, mode), timing)))
	} else {
		var parts []string
		if info.CritCount > 0 {
			parts = append(parts, fmt.Sprintf("%d CRIT", info.CritCount))
		}
		if info.WarnCount > 0 {
			parts = append(parts, fmt.Sprintf("%d WARN", info.WarnCount))
		}
		fmt.Println(render.StyleWarn.Render(
			fmt.Sprintf("%s  %s event(s) found%s", asciiOr("warn", "⚠️", mode), strings.Join(parts, ", "), timing)))
	}
}

// printTimelineIncidents shows events clustered into incidents — the story view.
// Only shown when there are 2+ incidents; with 0 or 1 the event list says it all.
func printTimelineIncidents(info *models.TimelineInfo, mode output.OutputMode) {
	if len(info.Incidents) < 2 {
		return
	}
	fmt.Printf("\n  Incidents (%d):\n", len(info.Incidents))
	for _, inc := range info.Incidents {
		icon := asciiOr("info", "•", mode)
		switch inc.Level {
		case "CRIT":
			icon = asciiOr("fail", iconFail, mode)
		case "WARN":
			icon = asciiOr("warn", "⚠️", mode)
		}
		extra := fmt.Sprintf("%d event", inc.EventCount)
		if inc.EventCount != 1 {
			extra += "s"
		}
		if inc.Sources > 1 {
			extra += fmt.Sprintf(", %d units", inc.Sources)
		}
		if inc.DurationSec >= 1 {
			extra += ", over " + timelineDur(inc.DurationSec)
		}
		fmt.Printf("    %s %-8s  %-50s  (%s)\n",
			icon, inc.StartStr, truncate(strings.ReplaceAll(inc.Summary, "\n", " "), 50), extra)
	}
}

// timelineDur renders an incident span compactly (e.g. "45s", "3m", "1h2m").
func timelineDur(sec int64) string {
	switch {
	case sec < 90:
		return fmt.Sprintf("%ds", sec)
	case sec < 3600:
		return fmt.Sprintf("%dm", sec/60)
	default:
		return fmt.Sprintf("%dh%dm", sec/3600, (sec%3600)/60)
	}
}

func printTimelineLoad(info *models.TimelineInfo, mode output.OutputMode) {
	if len(info.LoadSpikes) == 0 {
		return
	}
	fmt.Printf("\n  Load average:\n")
	for _, s := range info.LoadSpikes {
		icon := asciiOr("ok", iconOK, mode)
		if s.Load1 >= 8 {
			icon = asciiOr("fail", iconFail, mode)
		} else if s.Load1 >= 4 {
			icon = asciiOr("warn", "⚠️ ", mode)
		}
		fmt.Printf("  %s  %-16s  load: %.2f  %.2f  %.2f  (1m/5m/15m)\n",
			icon, s.TimeStr, s.Load1, s.Load5, s.Load15)
	}
}

func printTimelineEvents(events []models.TimelineEvent, mode output.OutputMode) {
	prevDay := ""
	for _, e := range events {
		day := time.Unix(e.TimestampUnix, 0).Format("Jan 02")
		if day != prevDay {
			fmt.Printf("  ── %s ─────────────────────────────────────────────\n", day)
			prevDay = day
		}
		icon := asciiOr("warn", "⚠️ ", mode)
		switch e.Level {
		case "CRIT":
			icon = asciiOr("fail", iconFail, mode)
		case "INFO":
			icon = asciiOr("info", "ℹ️ ", mode)
		}
		src := e.Source
		if e.Source == "journal" {
			src = "jrnl"
		}
		// Journal messages can carry raw non-UTF-8/binary/control bytes (see
		// decodeJournalMessage) — strip ANSI/OSC control sequences before they
		// reach the terminal.
		unit := truncateStr(output.SanitizeControl(e.Unit), 16)
		msg := truncateStr(output.SanitizeControl(e.Message), 55)
		countStr := ""
		if e.Count > 1 {
			countStr = fmt.Sprintf(" ×%d", e.Count)
		}
		fmt.Printf("  %s  %-8s  %-4s  %-16s  %s%s\n",
			icon, e.TimeStr, src, unit, msg, countStr)

		// Print hint block if present — same contract as dsd health hints
		if h := e.Hint; h != nil {
			if h.Explain != "" {
				fmt.Printf("     → %s\n", h.Explain)
			}
			if h.Inspect != "" {
				fmt.Printf("     → to inspect: %s\n", h.Inspect)
			}
			if h.Fix != "" {
				fmt.Printf("     → to fix:     %s\n", h.Fix)
			}
			if h.Persist != "" {
				fmt.Printf("     → to persist: %s\n", h.Persist)
			}
		}
	}
}
