package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/dashdiag/internal/analysis"
	"github.com/keyorixhq/dashdiag/internal/collectors"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/render"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

const (
	netIconWarn    = "⚠️ "
	netSvcResolved = "systemd-resolved"
	netFmtMbps     = "  %d Mbps"
	netIconUp      = "▲  "
)

func init() {
	rootCmd.AddCommand(netCmd)
	netCmd.AddCommand(netDeepCmd)
	netCmd.AddCommand(netDNSCmd)
	netCmd.Flags().Bool("deep", false, "deep scan — jitter, TCP retransmissions, TIME_WAIT, SYN backlog, conntrack")
}

var netCmd = &cobra.Command{
	Use:   "net",
	Short: "Network health — interfaces, latency, DNS, connections",
	RunE:  runNet,
}

// netDeepCmd is `dsd net deep` — equivalent to `dsd net --deep`.
var netDeepCmd = &cobra.Command{
	Use:   "deep",
	Short: "Deep network scan — jitter, TCP counters, conntrack (~30s)",
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := cmd.Parent().Flags().Set("deep", "true"); err != nil {
			return err
		}
		return runNet(cmd.Parent(), args)
	},
}

// netJSONResult is the machine-readable shape of `dsd net --json`. The deep-mode
// sub-collectors (NFS / BIND / DNS resolver) are included only when they ran.
type netJSONResult struct {
	Network  *models.NetworkInfo        `json:"network"`
	NFS      *models.NFSInfo            `json:"nfs,omitempty"`
	BIND     *models.BINDInfo           `json:"bind,omitempty"`
	Resolver *models.ResolverAuditInfo  `json:"resolver,omitempty"`
	Networkd *models.NetworkdConfigInfo `json:"networkd,omitempty"`
}

func runNet(cmd *cobra.Command, _ []string) error {
	ctx := context.Background()
	plain, _ := cmd.Flags().GetBool("plain")
	deepFlag, _ := cmd.Flags().GetBool("deep")
	jsonOut, _ := cmd.Flags().GetBool("json")
	outputFmt := ""
	if jsonOut {
		outputFmt = "json"
	}
	mode := output.DetectMode(plain, false, outputFmt)
	ctrCtx := collectors.ContainerContextViaSource()

	label := "Network health"
	var col runner.Collector = collectors.NewNetworkCollector()
	if deepFlag {
		label = "Network health (deep)"
		col = collectors.NewNetworkDeepCollector()
	}

	cols := []runner.Collector{col}
	if deepFlag {
		cols = append(cols, collectors.NewNFSCollector())
		cols = append(cols, collectors.NewBINDCollector())
		cols = append(cols, collectors.NewDNSResolverCollector())
		if collectors.NetworkdAvailable() {
			cols = append(cols, collectors.NewNetworkdConfigCollector())
		}
	}

	p := output.NewCommandProgress(label, 30*time.Second, mode, len(cols))
	p.Start()
	defer p.Done()

	var netResult runner.Result
	var nfsInfo *models.NFSInfo
	var bindInfo *models.BINDInfo
	var resolverInfo *models.ResolverAuditInfo
	var networkdInfo *models.NetworkdConfigInfo
	var allResults []runner.Result
	for r := range runner.RunAll(ctx, cols) {
		p.Step(r.Name)
		allResults = append(allResults, r)
		switch v := r.Data.(type) {
		case *models.NetworkInfo:
			netResult = r
		case *models.NFSInfo:
			nfsInfo = v
		case *models.BINDInfo:
			bindInfo = v
		case *models.ResolverAuditInfo:
			resolverInfo = v
		case *models.NetworkdConfigInfo:
			networkdInfo = v
		}
	}

	elapsed := p.Elapsed()

	info, ok := netResult.Data.(*models.NetworkInfo)
	if !ok || info == nil {
		return netResult.Err
	}
	verdict := recordResultSeverity(allResults)

	if mode == output.ModeJSON {
		return outputJSON(os.Stdout, netJSONResult{
			Network:  info,
			NFS:      nfsInfo,
			BIND:     bindInfo,
			Resolver: resolverInfo,
			Networkd: networkdInfo,
		})
	}

	printNetReport(info, mode, elapsed, ctrCtx, verdict)
	if nfsInfo != nil {
		printNFSReport(nfsInfo, mode)
	}
	if bindInfo != nil && bindInfo.Detected {
		printBINDReport(bindInfo)
	}
	if resolverInfo != nil && resolverInfo.Detected {
		printResolverAudit(resolverInfo)
	}
	if networkdInfo != nil && networkdInfo.Detected {
		printNetworkdReport(networkdInfo, mode)
	}
	return nil
}

// printNetworkdReport renders the systemd-networkd config-file permission audit.
// Silent on a healthy host (all files readable); loud only when networkd would
// silently ignore a config file.
func printNetworkdReport(info *models.NetworkdConfigInfo, mode output.OutputMode) {
	if len(info.UnreadableFiles) == 0 && len(info.FailedLinks) == 0 && len(info.StuckLinks) == 0 {
		fmt.Printf("\nsystemd-networkd: %s %d config file(s) readable, all links configured\n",
			netMark("ok", mode), info.TotalFiles)
		return
	}
	fmt.Printf("\nsystemd-networkd (%d config file(s))\n", info.TotalFiles)
	for _, f := range info.UnreadableFiles {
		fmt.Printf("  %s %s — mode %s, not readable by networkd (needs 0644) → silently ignored\n",
			netMark("warn", mode), f.Path, f.Mode)
	}
	if len(info.UnreadableFiles) > 0 {
		fmt.Printf("  to fix: chmod 644 %s\n", info.UnreadableFiles[0].Path)
	}
	for _, l := range info.FailedLinks {
		fmt.Printf("  %s %s — SETUP=failed (operational: %s) → config did not apply\n",
			netMark("warn", mode), l.Name, l.Operational)
	}
	for _, l := range info.StuckLinks {
		fmt.Printf("  %s %s — SETUP=configuring long after boot (operational: %s) → never reached configured/routable\n",
			netMark("warn", mode), l.Name, l.Operational)
	}
}

// netMark returns the status marker for a net report line. In --plain mode it
// returns an ASCII token (OK/WARN/CRIT/INFO) so the output is emoji-free and
// machine-parseable like `dsd health --plain`; in human/report mode it returns
// the exact glyph the report has always used (output stays byte-identical).
func netMark(level string, mode output.OutputMode) string {
	if mode == output.ModePlain {
		switch level {
		case "ok":
			return "OK"
		case "warn":
			return "WARN"
		case "fail":
			return "CRIT"
		case "info":
			return "INFO"
		}
		return level
	}
	switch level {
	case "ok":
		return iconOK
	case "warn":
		return netIconWarn
	case "fail":
		return iconFail
	case "info":
		return "ℹ️ "
	}
	return ""
}

// netConcerns counts the actionable issues in the standalone `dsd net` verdict,
// kept as one pure function so its thresholds can't drift from `dsd health`'s
// checkNetwork (the sibling-divergence class, #275 — gateway latency >50ms,
// conntrack ≥60%, packet-loss via GatewayPacketLossLevel). Pinned by the cmd↔
// health consistency test (cmd_health_consistency_test.go).
func netConcerns(info *models.NetworkInfo) int {
	issues := 0
	issues += countSteamOSWifiIssues(info.SteamOSWifi)
	if len(analysis.NetUpWithoutAddress(*info)) > 0 {
		issues++
	}
	if info.PrimaryInterfaceDown {
		issues++
	}
	// Thresholds mirror checkNetwork so `dsd net` and `dsd health` agree on the
	// same data (elevated latency >50ms; packet-loss WARN at >=10%).
	if info.GatewayPingMs > 50 || info.GatewayPingMs < 0 {
		issues++
	}
	if analysis.GatewayPacketLossLevel(info.GatewayPacketLossPct) != "" {
		issues++
	}
	if info.DNSFailed {
		issues++
	}
	if info.CloseWaitCount > 100 {
		issues++
	}
	if tcpCounterIsIssue(analysis.DeepTCPCounterLevel("listen_overflow", info.ListenOverflows, info.UptimeSec)) {
		issues++
	}
	if tcpCounterIsIssue(analysis.DeepTCPCounterLevel("syn_retrans", info.SynRetransCount, info.UptimeSec)) {
		issues++
	}
	if tcpCounterIsIssue(analysis.DeepTCPCounterLevel("retrans_fail", info.RetransFailCount, info.UptimeSec)) {
		issues++
	}
	if info.ConntrackUsedPct >= 60 {
		issues++
	}
	if analysis.TimeWaitLevel(info.TimeWaitCount) != "" {
		issues++
	}
	if lv, _, _ := analysis.EphemeralPortLevel(*info); lv != "" {
		issues++
	}
	for _, iface := range info.Interfaces {
		if analysis.CarrierFlapping(iface, info.UptimeSec) || analysis.TxDropsHigh(iface.TxDrops, iface.TxPackets) {
			issues++
		}
	}
	return issues
}

func printNetReport(info *models.NetworkInfo, mode output.OutputMode, elapsed time.Duration, ctrCtx platform.ContainerContext, v render.VerdictInfo) { //nolint:cyclop,funlen // NOSONAR — report renderer; each branch is a distinct display condition, not nested logic
	sep := strings.Repeat("─", 56)
	timing := fmt.Sprintf(" in %.1fs", elapsed.Seconds())

	// Interfaces — skip unconfigured down interfaces (e.g. WiFi with no IP)
	visible := make([]models.InterfaceInfo, 0, len(info.Interfaces))
	for _, iface := range info.Interfaces {
		// Skip interfaces that are unconfigured and not the primary:
		// - no IP assigned, AND
		// - either down or no carrier (operstate check)
		// This suppresses WiFi interfaces that are administratively up
		// but have no carrier/connection (common on server installs).
		if iface.IP == "" && iface.Name != info.PrimaryInterface {
			continue // no IP, not primary — not interesting
		}
		visible = append(visible, iface)
	}
	// A host whose only up interfaces have no address (link-local IPv6 only, no
	// route) used to print "Interfaces (0)" and a healthy verdict.
	if bare := analysis.NetUpWithoutAddress(*info); len(bare) > 0 {
		fmt.Printf("\nInterfaces (%d)\n", len(bare))
		for _, name := range bare {
			fmt.Printf("  %s  %-12s no IP address (link-local only)\n", netMark("warn", mode), name)
		}
		visible = visible[:0]
	} else {
		fmt.Printf("\nInterfaces (%d)\n", len(visible))
	}
	for _, iface := range visible {
		statusIcon := netMark("ok", mode)
		if !iface.Up {
			statusIcon = netMark("fail", mode)
		}

		primary := ""
		if iface.Name == info.PrimaryInterface {
			primary = "  ← primary"
		}

		if iface.WiFi != nil {
			// WiFi interface: IP  "SSID"  band  speed  signal
			details := iface.IP
			if iface.WiFi.SSID != "" {
				// SSID is attacker-chosen — any nearby AP can broadcast one
				// containing terminal control/escape bytes (Finding:
				// internal-collectors-22-03).
				details += fmt.Sprintf("  \"%s\"", output.SanitizeControl(iface.WiFi.SSID))
			}
			if iface.WiFi.Band != "" {
				details += fmt.Sprintf("  %s", iface.WiFi.Band)
			} else if iface.WiFi.FreqGHz > 0 {
				details += fmt.Sprintf("  %.2fGHz", iface.WiFi.FreqGHz)
			}
			if iface.WiFi.RateMbps > 0 {
				details += fmt.Sprintf(netFmtMbps, iface.WiFi.RateMbps)
			}
			if iface.WiFi.SignalDBm != 0 {
				var sigIcon string
				switch {
				case iface.WiFi.SignalDBm >= -60:
					sigIcon = "▲▲▲"
				case iface.WiFi.SignalDBm >= -70:
					sigIcon = "▲▲ "
				case iface.WiFi.SignalDBm >= -80:
					sigIcon = netIconUp
				default:
					sigIcon = "!  "
				}
				details += fmt.Sprintf("  %s %ddBm", sigIcon, iface.WiFi.SignalDBm)
			}
			if iface.RxDrops > 0 {
				details += fmt.Sprintf("  drops:%d", iface.RxDrops)
			}
			fmt.Printf("  %s  %-12s %s%s\n", statusIcon, iface.Name, details, primary)
		} else {
			// Wired interface: IP  speed  [USB]  drops  errors
			details := iface.IP
			if iface.SpeedMbps > 0 {
				details += fmt.Sprintf(netFmtMbps, iface.SpeedMbps)
			}
			if iface.IsUSB {
				if iface.Driver != "" {
					details += fmt.Sprintf("  [USB:%s]", iface.Driver)
				} else {
					details += "  [USB]"
				}
			}
			if iface.RxDrops > 0 || iface.TxDrops > 0 {
				details += fmt.Sprintf("  drops rx:%d tx:%d", iface.RxDrops, iface.TxDrops)
			}
			if iface.RxErrors > 0 || iface.TxErrors > 0 {
				details += fmt.Sprintf("  errors rx:%d tx:%d", iface.RxErrors, iface.TxErrors)
			}
			fmt.Printf("  %s  %-12s %s%s\n", statusIcon, iface.Name, details, primary)
		}
	}

	// Bond interfaces
	printNetBonds(info)

	printNetLinkFindings(info, mode)

	// Connectivity
	fmt.Println("\nConnectivity")
	if info.ConnectivityProbeDisabled {
		// The probe never ran (offline by default; --network enables it). Zero
		// values here are "unset", not measurements — don't print "0.0 ms".
		for _, label := range []string{"Gateway ping", "Internet ping", "DNS resolution"} {
			fmt.Printf("  %s  %-24s not measured (offline; use --network)\n", netMark("info", mode), label+":")
		}
	} else {
		printNetMetric("Gateway ping", info.GatewayPingMs, "ms", 50, 200, mode)
		printNetMetric("Internet ping", info.InternetPingMs, "ms", 50, 200, mode)
		printNetMetric("DNS resolution", info.DNSResolvesMs, "ms", analysis.DNSResolveWarnMs, analysis.DNSResolveCritMs, mode)
	}
	if info.JitterMs > 0 && !info.ConnectivityProbeDisabled {
		printNetMetric("Jitter", info.JitterMs, "ms", 20, 50, mode)
	}
	// Packet loss is sampled from 2-3 pings; classify identically to dsd health
	// (analysis.GatewayPacketLoss*Pct) so the two commands agree (BUG-050 class).
	if info.GatewayPacketLossPct > 0 {
		printNetMetric("Packet loss (gw)", info.GatewayPacketLossPct, "%", analysis.GatewayPacketLossWarnPct, analysis.GatewayPacketLossCritPct, mode)
	}
	if info.InternetPacketLossPct > 0 {
		printNetMetric("Packet loss (net)", info.InternetPacketLossPct, "%", analysis.GatewayPacketLossWarnPct, analysis.GatewayPacketLossCritPct, mode)
	}
	if info.ICMPBlocked {
		fmt.Printf("  %s  ICMP blocked — using TCP fallback for ping\n", netMark("info", mode))
	}

	// TCP connection states
	fmt.Println("\nTCP States")
	states := netReadTCPStates()
	if len(states) == 0 {
		fmt.Printf("  %s  no active connections\n", netMark("ok", mode))
	} else {
		for state, count := range states {
			icon := netMark("ok", mode)
			if state == "CLOSE-WAIT" && count > 100 {
				icon = netMark("warn", mode)
			} else if state == "TIME-WAIT" && count > 500 {
				icon = netMark("warn", mode)
			}
			fmt.Printf("  %s  %-16s %d\n", icon, state, count)
		}
	}

	// Extra info
	if info.NATDetected {
		fmt.Printf("\n  %s  NAT detected — behind router or in container\n", netMark("info", mode))
	}

	// Deep TCP metrics — shown when collected by NetworkDeepCollector
	if info.SynRetransCount > 0 || info.ListenOverflows > 0 || info.RetransFailCount > 0 || info.TimeWaitCount > 0 {
		fmt.Println("\nTCP Kernel Counters (cumulative since boot)")
		printTCPCounterLevel("SYN retransmissions", info.SynRetransCount,
			analysis.DeepTCPCounterLevel("syn_retrans", info.SynRetransCount, info.UptimeSec))
		printTCPCounterLevel("Listen queue overflows", info.ListenOverflows,
			analysis.DeepTCPCounterLevel("listen_overflow", info.ListenOverflows, info.UptimeSec))
		printTCPCounterLevel("Retransmit failures", info.RetransFailCount,
			analysis.DeepTCPCounterLevel("retrans_fail", info.RetransFailCount, info.UptimeSec))
		printTCPCounter("TIME_WAIT sockets", info.TimeWaitCount, analysis.TimeWaitWarnCount, analysis.TimeWaitCritCount)
		if info.ConntrackUsedPct > 0 {
			printNetMetric("Conntrack used", info.ConntrackUsedPct, "%", 60, 80, mode)
		}
	}
	if ctrCtx.InContainer {
		fmt.Printf("\n  %s  Running inside a container\n", netMark("info", mode))
	}

	printNetSteamOSWifi(info)

	// Summary
	fmt.Println()
	fmt.Println(sep)
	issues := netConcerns(info)

	if issues == 0 {
		fmt.Println(subcommandSummary(v, "Network", netMark("ok", mode)+" ", netMark("warn", mode)+" ", timing))
	} else {
		fmt.Println(render.StyleWarn.Render(fmt.Sprintf("%s %d network concern(s) found%s", netMark("warn", mode), issues, timing)))
	}
}

// printNetSteamOSWifi renders the SteamOS Wi-Fi + Remote Play profile section
// (Spec 20 + 22B). Absent on non-SteamOS systems.
func printNetSteamOSWifi(info *models.NetworkInfo) {
	w := info.SteamOSWifi
	if w == nil {
		return
	}
	fmt.Println("\n[SteamOS Wi-Fi]")
	backend := w.Backend
	if backend == "" {
		backend = "unknown"
	}
	switch {
	case w.BothBackends:
		fmt.Printf("  ⚠️  Backend: iwd + wpa_supplicant both active (conflict)\n")
	case w.DevMode:
		fmt.Printf("  ℹ️  Backend: %s (dev-mode workaround)\n", backend)
	default:
		fmt.Printf("  ✅ Backend: %s\n", backend)
	}
	if w.SSIDConflict {
		fmt.Printf("  ⚠️  SSID conflict: %q on both 2.4GHz and 5GHz — rename one band\n", w.ConflictSSID)
	}
	switch {
	case !w.CDNDNSKnown:
		// CDN DNS not measured — stay quiet
	case w.CDNDNSms > 500:
		fmt.Printf("  ⚠️  Steam CDN DNS: %dms (slow — set DNS to 1.1.1.1/8.8.8.8)\n", w.CDNDNSms)
	default:
		fmt.Printf("  ✅ Steam CDN DNS: %dms\n", w.CDNDNSms)
	}

	if !w.Connected {
		fmt.Println("  ℹ️  Wi-Fi not connected — Remote Play profile unavailable")
		return
	}
	fmt.Println("\n[Wi-Fi — Remote Play profile]")
	fmt.Printf("  %s Band:    %s\n", iconBand(w.BandGHz), bandLabel(w.BandGHz))
	if w.Channel != 0 {
		fmt.Printf("  ℹ️  Channel: %d (%d MHz)\n", w.Channel, w.FrequencyMHz)
	}
	fmt.Printf("  %s Width:   %d MHz\n", iconWidth(w.WidthMHz), w.WidthMHz)
	if w.SignalDBm != 0 {
		fmt.Printf("  %s Signal:  %d dBm\n", iconSignal(w.SignalDBm), w.SignalDBm)
	}
}

func bandLabel(ghz float64) string {
	switch ghz {
	case 2.4:
		return "2.4GHz"
	case 5:
		return "5GHz"
	case 6:
		return "6GHz"
	default:
		return "unknown"
	}
}

func iconBand(ghz float64) string {
	if ghz == 2.4 {
		return netIconWarn
	}
	return iconOK
}

func iconWidth(mhz int) string {
	if mhz == 20 {
		return netIconWarn
	}
	return iconOK
}

func iconSignal(dbm int) string {
	switch {
	case dbm < -75:
		return iconFail
	case dbm <= -65:
		return netIconWarn
	default:
		return iconOK
	}
}

// countSteamOSWifiIssues counts SteamOS Wi-Fi concerns for the net summary line.
func countSteamOSWifiIssues(w *models.SteamOSWifi) int {
	if w == nil {
		return 0
	}
	n := 0
	if w.BothBackends {
		n++
	}
	if w.SSIDConflict {
		n++
	}
	if w.CDNDNSKnown && w.CDNDNSms > 500 {
		n++
	}
	if w.Connected {
		if w.BandGHz == 2.4 {
			n++
		}
		if w.WidthMHz == 20 {
			n++
		}
		if w.SignalDBm != 0 && w.SignalDBm <= -65 {
			n++
		}
	}
	return n
}

func printNetMetric(label string, val float64, unit string, warn, crit float64, mode output.OutputMode) {
	if val < 0 {
		fmt.Printf("  %s  %-24s unreachable\n", netMark("fail", mode), label+":")
		return
	}
	icon := netMark("ok", mode)
	if val >= crit {
		icon = netMark("fail", mode)
	} else if val >= warn {
		icon = netMark("warn", mode)
	}
	fmt.Printf("  %s  %-24s %.1f %s\n", icon, label+":", val, unit)
}

func printTCPCounter(label string, val int, warn, crit int) {
	if val == 0 {
		return // skip zero counters
	}
	icon := iconOK
	if val >= crit {
		icon = iconFail
	} else if val >= warn {
		icon = netIconWarn
	}
	fmt.Printf("  %s  %-24s %d\n", icon, label+":", val)
}

// printTCPCounterLevel renders a cumulative since-boot counter whose severity was
// already decided (rate-normalized against uptime) by analysis.DeepTCPCounterLevel,
// so the `dsd net` table can't disagree with `dsd health`. An empty level means
// the value is at/below the reporting floor — shown green, not flagged.
func printTCPCounterLevel(label string, val int, level string) {
	if val == 0 {
		return // skip zero counters
	}
	icon := iconOK
	switch level {
	case "CRIT":
		icon = iconFail
	case "WARN":
		icon = netIconWarn
	case "INFO":
		icon = "ℹ️ "
	}
	fmt.Printf("  %s  %-24s %d\n", icon, label+":", val)
}

// tcpCounterIsIssue reports whether a DeepTCPCounterLevel result counts toward the
// `dsd net` summary issue tally (WARN/CRIT do; INFO/"" are context, not issues).
func tcpCounterIsIssue(level string) bool {
	return level == "WARN" || level == "CRIT"
}

func netReadTCPStates() map[string]int {
	return netReadTCPStatesFrom("/proc/net/tcp", "/proc/net/tcp6")
}

func netReadTCPStatesFrom(tcp4Path, tcp6Path string) map[string]int {
	states := make(map[string]int)
	tcpStateNames := map[string]string{
		"01": "ESTAB", "02": "SYN-SENT", "03": "SYN-RECV",
		"04": "FIN-WAIT-1", "05": "FIN-WAIT-2", "06": "TIME-WAIT",
		"07": "CLOSE", "08": "CLOSE-WAIT", "09": "LAST-ACK",
		"0B": "CLOSING",
	}
	for _, path := range []string{tcp4Path, tcp6Path} {
		data, err := os.ReadFile(path) // #nosec G304 -- caller-controlled path; production callers pass hardcoded /proc paths
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			if name, ok := tcpStateNames[fields[3]]; ok {
				states[name]++
			}
		}
	}
	return states
}

// ── dsd net dns ───────────────────────────────────────────────────────────────

var netDNSCmd = &cobra.Command{
	Use:   "dns",
	Short: "DNS resolver audit — config source, nameservers, resolution test, quality checks",
	RunE:  runNetDNS,
}

func runNetDNS(cmd *cobra.Command, _ []string) error {
	ctx := context.Background()
	plain, _ := cmd.Parent().Flags().GetBool("plain")
	jsonOut, _ := cmd.Parent().Flags().GetBool("json")
	outputFmt := ""
	if jsonOut {
		outputFmt = "json"
	}
	mode := output.DetectMode(plain, false, outputFmt)

	p := output.NewCommandProgress("DNS resolver audit", 8*time.Second, mode, 1)
	p.Start()
	defer p.Done()

	var result runner.Result
	for r := range runner.RunAll(ctx, []runner.Collector{collectors.NewDNSCollector()}) {
		p.Step(r.Name)
		result = r
	}

	info, ok := result.Data.(*models.DNSResolverInfo)
	if !ok || info == nil {
		return result.Err
	}
	// Propagate DNS severity to the exit code so `dsd net dns` gates in CI like
	// the parent `dsd net` does (checkDNS emits CRIT on external-resolution
	// failure). Without this the subcommand always exited 0.
	recordResultSeverity([]runner.Result{result})

	if mode == output.ModeJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(info)
		return nil
	}

	printDNS(info, mode)
	return nil
}

func printNetBonds(info *models.NetworkInfo) {
	if len(info.Bonds) == 0 {
		return
	}
	fmt.Printf("\nBond interfaces (%d)\n", len(info.Bonds))
	for _, b := range info.Bonds {
		icon := iconOK
		statusStr := ""
		if b.AllDown {
			icon = iconFail
			statusStr = "  ALL SLAVES DOWN"
		} else if b.Degraded {
			icon = netIconWarn
			statusStr = fmt.Sprintf("  DEGRADED — %d/%d slaves up", len(b.Slaves)-b.DownSlaves, len(b.Slaves))
		} else if len(b.Slaves) < 2 {
			icon = netIconWarn
			statusStr = "  only 1 slave — no redundancy"
		}
		modeStr := b.ModeShort
		if modeStr == "" {
			modeStr = b.Mode
		}
		fmt.Printf("  %s  %-12s  %s%s\n", icon, b.Name, modeStr, statusStr)
		for _, s := range b.Slaves {
			slaveIcon := "  ✅"
			if s.MIIStatus != "up" {
				slaveIcon = "  ❌"
			}
			speedStr := ""
			if s.SpeedMbps > 0 {
				speedStr = fmt.Sprintf(netFmtMbps, s.SpeedMbps)
			}
			usbStr := ""
			if isUSBSlave(s.Name) {
				usbStr = "  [USB]"
			}
			linkFails := ""
			if s.LinkFails > 0 {
				linkFails = fmt.Sprintf("  %d link failures", s.LinkFails)
			}
			activeStr := ""
			if b.ActiveSlave == s.Name {
				activeStr = "  ← active"
			}
			fmt.Printf("    %s  %-14s  MII:%-4s%s%s%s%s\n",
				slaveIcon, s.Name, s.MIIStatus, speedStr, usbStr, linkFails, activeStr)
		}
	}
}

// isUSBSlave checks if a network interface is USB-based via sysfs. Routed through
// the active source so capture/replay reproduces it instead of hitting live sysfs.
func isUSBSlave(iface string) bool {
	link, err := collectors.ReadlinkViaSource(fmt.Sprintf("/sys/class/net/%s/device/subsystem", iface))
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(link), "usb")
}

func printDNS(info *models.DNSResolverInfo, mode output.OutputMode) {
	human := mode == output.ModeHuman
	if human {
		fmt.Fprintln(os.Stdout, "\n🔍  DNS resolver audit")
	}

	// The audit is Linux-only (resolv.conf / NetworkManager / systemd-resolved).
	// Off Linux every field is the zero value, so report it as unavailable
	// rather than rendering "External resolution FAILED" / "none configured",
	// which would read as real failures.
	if !info.Available {
		printLine(mode, "info", "Resolver audit", "not available on this platform (Linux only)")
		return
	}

	// Manager + config source
	printLine(mode, "info", "Manager", info.Manager)
	if info.ConfigFile != "" && info.ConfigFile != "/etc/resolv.conf" {
		printLine(mode, "info", "resolv.conf →", info.ConfigFile)
	}
	if info.StubMode {
		printLine(mode, "ok", "Stub mode", "systemd-resolved stub (127.0.0.53)")
	}

	// Nameservers
	if len(info.Nameservers) > 0 {
		printLine(mode, "info", "Nameservers",
			output.SanitizeControl(strings.Join(info.Nameservers, "  ")))
	} else {
		printLine(mode, "warn", "Nameservers", "none configured")
	}

	// Search domains
	if len(info.SearchDomains) > 0 {
		printLine(mode, "info", "Search domains",
			output.SanitizeControl(strings.Join(info.SearchDomains, "  ")))
	}

	// Options
	if len(info.Options) > 0 {
		printLine(mode, "info", "Options", strings.Join(info.Options, "  "))
	}

	// Resolution test
	if info.ExternalResolvesOK {
		printLine(mode, "ok", "External resolution",
			fmt.Sprintf("ok  %dms", info.ExternalLatencyMs))
	} else {
		printLine(mode, "fail", "External resolution", "FAILED")
		if info.ResolvTestError != "" {
			fmt.Printf("     → %s\n", output.SanitizeControl(info.ResolvTestError))
		}
	}

	if info.InternalResolvesOK {
		printLine(mode, "ok", "Internal (hostname)", "ok")
	} else {
		printLine(mode, "warn", "Internal (hostname)", "could not resolve own hostname")
	}

	// Quality flags
	if info.TooManyNameservers {
		printLine(mode, "warn", "Nameserver count",
			fmt.Sprintf("%d — libc silently ignores >3", len(info.Nameservers)))
	}
	if info.HasLoopback {
		printLine(mode, "warn", "Loopback NS", "127.x present but stub not active")
	}
	if info.NdotsHigh > 0 {
		printLine(mode, "warn", "ndots",
			fmt.Sprintf("%d — high, may cause excessive lookups", info.NdotsHigh))
	}
	if info.IPv6Only {
		printLine(mode, "warn", "IPv6-only", "no IPv4 fallback resolver")
	}
	if len(info.DuplicateNameserver) > 0 {
		printLine(mode, "info", "Duplicates",
			strings.Join(info.DuplicateNameserver, ", "))
	}
	if info.PublicFallback {
		printLine(mode, "info", "Public DNS", "8.8.8.8/1.1.1.1 in resolver list")
	}
}

// printNFSReport renders the NFS mounts section appended to dsd net deep output.
func printNFSReport(info *models.NFSInfo, mode output.OutputMode) {
	if len(info.Mounts) == 0 {
		return
	}
	fmt.Printf("\n[NFS mounts] — %d found\n", len(info.Mounts))
	for _, m := range info.Mounts {
		icon := iconOK
		status := fmt.Sprintf("healthy (%dms)", m.LatencyMs)
		if m.Stale {
			icon = iconFail
			status = "STALE (timeout after 2s)"
		} else if !m.Healthy {
			icon = netIconWarn
			status = "error"
		}
		fmt.Printf("  %s %-22s  %s:%s  %s\n",
			icon, m.Mount, m.Server, m.Export, status)
		if m.Stale && m.ServerCheckSkipped {
			fmt.Printf("       %s server %s: not measured (DSD_OFFLINE set)\n", netIconWarn, m.Server)
		} else if m.Stale {
			srvIcon := iconFail
			if m.ServerReachable {
				srvIcon = iconOK
			}
			fmt.Printf("       %s server %s: %s\n", srvIcon, m.Server,
				map[bool]string{true: "reachable", false: "unreachable (ping timeout)"}[m.ServerReachable])
			portIcon := map[bool]string{true: iconOK, false: iconFail}[m.NFSPortOpen]
			fmt.Printf("       %s NFS port 2049: %s\n", portIcon,
				map[bool]string{true: "open", false: "unreachable"}[m.NFSPortOpen])
		}
		for _, warn := range m.OptionsWarnings {
			fmt.Printf("       ⚠️   mount option: %s\n", warn)
		}
	}

	fmt.Printf("\n  [rpcbind] ")
	switch {
	case info.RpcbindActive:
		fmt.Println("✅ active")
	case analysis.NFSHasV3Mount(info.Mounts):
		fmt.Println("⚠️  inactive — NFSv3 mounts present, NFS client operations may fail")
	default:
		// rpcbind is irrelevant for NFSv4 (single port 2049); a v4-only host runs
		// fine without it — don't false-alarm. Matches checkNFS (dsd health).
		fmt.Println("ℹ️  inactive — not required (NFSv4 only)")
	}

	if info.RetransPerMin > 0 || info.ReadOpsPerMin > 0 {
		fmt.Printf("\n  [NFS stats]\n")
		if info.RetransPerMin > 0 {
			// retrans is cumulative since boot; flag on the RATE, not the raw count
			// (matches analysis.NFSRetransConcern / checkNFS), else a long-uptime
			// host shows ⚠️ forever after one transient blip.
			icon := iconOK
			if analysis.NFSRetransConcern(*info) {
				icon = netIconWarn
			}
			fmt.Printf("  %s Retransmissions:  %.0f\n", icon, info.RetransPerMin)
		}
		if info.ReadOpsPerMin > 0 || info.WriteOpsPerMin > 0 {
			fmt.Printf("     Read ops:        %.0f\n", info.ReadOpsPerMin)
			fmt.Printf("     Write ops:       %.0f\n", info.WriteOpsPerMin)
		}
	}
	_ = mode
}

// printBINDReport renders the BIND/named section appended to dsd net deep output.
func printBINDReport(info *models.BINDInfo) {
	verStr := ""
	if info.Version != "" {
		verStr = fmt.Sprintf("  [BIND %s", info.Version)
		if info.Uptime != "" {
			verStr += ", up " + info.Uptime
		}
		verStr += "]"
	}
	fmt.Printf("\n[DNS server (BIND)]%s\n", verStr)

	// Service
	svcIcon := map[bool]string{true: iconOK, false: iconFail}[info.ServiceActive]
	fmt.Printf("  %s named: %s\n", svcIcon,
		map[bool]string{true: "active", false: "inactive"}[info.ServiceActive])

	// Port 53. When ss was unavailable we couldn't verify listeners — say so
	// instead of a false "NOT listening" (matches checkBIND).
	switch {
	case !info.PortsChecked:
		fmt.Println("  ℹ️  Port 53: not verified — ss (iproute2) unavailable")
	case info.Port53TCP && info.Port53UDP:
		fmt.Println("  ✅ Port 53: listening (TCP + UDP)")
	case !info.Port53TCP && !info.Port53UDP:
		fmt.Println("  ⚠️  Port 53: NOT listening on port 53")
	case !info.Port53TCP:
		fmt.Println("  ⚠️  Port 53: UDP only (TCP not listening)")
	default:
		fmt.Println("  ⚠️  Port 53: TCP only (UDP not listening)")
	}

	// Config check
	cfgIcon := map[bool]string{true: iconOK, false: iconFail}[info.ConfigOK]
	cfgStatus := "no syntax errors"
	if !info.ConfigOK {
		cfgStatus = info.ConfigError
	}
	fmt.Printf("  %s named-checkconf: %s\n", cfgIcon, cfgStatus)

	// Zone validation
	if len(info.Zones) > 0 {
		for _, z := range info.Zones {
			if z.OK {
				fmt.Printf("  ✅ Zone %-30s OK\n", z.Name)
			} else {
				fmt.Printf("  ❌ Zone %-30s FAILED\n", z.Name)
				if z.Error != "" {
					fmt.Printf("       Error: %s\n", z.Error)
				}
				fmt.Printf("     → named-checkzone %s %s\n", z.Name, z.File)
				fmt.Printf("     → rndc reload %s  (after fixing)\n", z.Name)
			}
		}
	}

	// DNS query test. Honor QueryTested: when dig/bind-utils isn't installed the
	// test never ran, so a !QueryOK must read "not tested", not "named not
	// answering" (a false outage). Matches checkBIND (dsd health).
	switch {
	case !info.QueryTested:
		fmt.Println("  ℹ️  DNS query test: not run — dig/bind-utils not installed")
	case info.QueryOK:
		fmt.Printf("  ✅ DNS query test: localhost resolves in %dms\n", info.QueryLatencyMs)
	default:
		fmt.Println("  ❌ DNS query test: FAILED — named running but not answering queries")
	}

	// Query stats from rndc
	if info.QueryCount > 0 {
		fmt.Printf("     Queries served: %d\n", info.QueryCount)
	}
}

// printResolverAudit renders the [DNS Resolver] section appended to dsd net deep.
func printResolverAudit(info *models.ResolverAuditInfo) {
	fmt.Println("\n[DNS Resolver]")
	printResolverIdentity(info)

	if info.ResolverType == netSvcResolved && info.ResolverActive {
		printResolverDNSSEC(info)
		printResolverDoT(info)
		printResolverDNSSECTest(info)
	} else if info.FallbackNote != "" {
		fmt.Printf("  ℹ️  %s\n", info.FallbackNote)
		if len(info.NMNameservers) > 0 {
			fmt.Printf("  ✅ DNS servers: %s\n", strings.Join(info.NMNameservers, "  "))
		}
	}

	printResolverVPN(info)
	printResolverNext(info)
}

// printResolverIdentity renders the resolver type and resolv.conf mode lines.
func printResolverIdentity(info *models.ResolverAuditInfo) {
	if info.ResolverActive {
		fmt.Printf("  ✅ Resolver: %s (active)\n", info.ResolverType)
	} else {
		// Not having systemd-resolved is not an error — INFO, never WARN.
		fmt.Printf("  ℹ️  Resolver: %s\n", info.ResolverType)
	}

	switch info.ResolvConfMode {
	case "stub":
		fmt.Printf("  ✅ resolv.conf: stub mode (correct — %s)\n", info.ResolvConfTarget)
	case "uplink":
		fmt.Printf("  ⚠️  resolv.conf: uplink mode (bypasses stub — loses split-DNS)\n")
	default:
		if info.ResolverType == netSvcResolved && info.ResolverActive {
			fmt.Println("  ⚠️  resolv.conf: custom file — systemd-resolved is not managing it")
		} else {
			fmt.Println("  ℹ️  resolv.conf: custom/unmanaged file")
		}
	}
}

// printResolverDNSSEC renders the DNSSEC configured/effective line.
func printResolverDNSSEC(info *models.ResolverAuditInfo) {
	if info.DNSSECDegraded {
		fmt.Printf("  ⚠️  DNSSEC: configured %s, but degraded in practice\n", info.DNSSECConfigured)
		if info.DNSSECDegradedReason != "" {
			fmt.Printf("     Reason: %s\n", info.DNSSECDegradedReason)
		}
		return
	}
	state := info.DNSSECActive
	if state == "" {
		state = info.DNSSECConfigured
	}
	fmt.Printf("  ✅ DNSSEC: %s\n", state)
}

// printResolverDoT renders the DNS-over-TLS line when known.
func printResolverDoT(info *models.ResolverAuditInfo) {
	switch info.DoTStatus {
	case "", "no":
		fmt.Println("  ℹ️  DNS-over-TLS: off")
	case "opportunistic":
		fmt.Println("  ✅ DNS-over-TLS: opportunistic")
	default:
		fmt.Printf("  ✅ DNS-over-TLS: %s\n", info.DoTStatus)
	}
}

// printResolverDNSSECTest renders the live DNSSEC validation test result.
func printResolverDNSSECTest(info *models.ResolverAuditInfo) {
	if !info.DNSSECTestRan {
		return
	}
	if info.DNSSECTestPassed {
		fmt.Println("  ✅ DNSSEC validation test: passed (sigok.verteiltesysteme.net)")
		return
	}
	if strings.HasPrefix(info.DNSSECTestError, "timeout") {
		fmt.Printf("  ℹ️  DNSSEC validation test: skipped — %s\n", info.DNSSECTestError)
		return
	}
	fmt.Printf("  ⚠️  DNSSEC validation test: %s\n", info.DNSSECTestError)
}

// printResolverVPN renders the VPN DNS routing line.
func printResolverVPN(info *models.ResolverAuditInfo) {
	switch {
	case info.VPNInterface == "":
		fmt.Println("  ✅ VPN DNS routing: not applicable (no VPN interface detected)")
	case info.VPNDNSIntegrated == nil:
		fmt.Printf("  ℹ️  VPN DNS routing: %s up — cannot verify without systemd-resolved\n", info.VPNInterface)
	case *info.VPNDNSIntegrated:
		fmt.Printf("  ✅ VPN DNS routing: DNS routed through %s\n", info.VPNInterface)
	default:
		fmt.Printf("  ⚠️  VPN DNS routing: %s is up but DNS is not routed through it\n", info.VPNInterface)
	}
}

// printResolverNext prints the investigation commands.
func printResolverNext(info *models.ResolverAuditInfo) {
	if info.ResolverType != netSvcResolved || !info.ResolverActive {
		return
	}
	fmt.Println("\nNext:")
	fmt.Println("  → resolvectl status")
	fmt.Println("  → resolvectl query sigok.verteiltesysteme.net")
}

// printNetLinkFindings lists the per-interface link problems that netConcerns
// counts (carrier flaps, TX drops). Without it the verdict read "WARN 1 network
// concern(s)" over an all-OK report; dsd health already printed them.
func printNetLinkFindings(info *models.NetworkInfo, mode output.OutputMode) {
	var lines []string
	for _, iface := range info.Interfaces {
		name := output.SanitizeControl(iface.Name)
		if analysis.CarrierFlapping(iface, info.UptimeSec) {
			lines = append(lines, fmt.Sprintf("  %s  %-12s link flapped %d times since boot — check cable, SFP/transceiver or switch port (suspend/resume also bumps this counter)", netMark("warn", mode), name, iface.CarrierChanges))
		}
		if analysis.TxDropsHigh(iface.TxDrops, iface.TxPackets) {
			lines = append(lines, fmt.Sprintf("  %s  %-12s %d dropped TX packets — qdisc/queue overflow or driver/link problem", netMark("warn", mode), name, iface.TxDrops))
		}
	}
	if len(lines) == 0 {
		return
	}
	fmt.Println("\nLink")
	for _, l := range lines {
		fmt.Println(l)
	}
}
