package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/dashdiag/internal/output"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// compareSnapshot is the minimal subset of dsd health --json we need.
type compareSnapshot struct {
	Hostname  string           `json:"hostname"`
	Timestamp string           `json:"timestamp"`
	Version   string           `json:"version"`
	Checks    []compareCheck   `json:"checks"`
	Insights  []compareInsight `json:"insights"`
}

type compareCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

type compareInsight struct {
	Level   string `json:"level"`
	Check   string `json:"check"`
	Message string `json:"message"`
}

var compareCmd = &cobra.Command{
	Use:   "compare [file1.json] [file2.json] ...",
	Short: "Compare health snapshots across multiple hosts",
	Long: `Compare dsd health --json snapshots from multiple hosts.

Reads snapshots from files or stdin and shows:
  - Which checks differ between hosts
  - Which host looks like an outlier
  - Per-check status matrix across all hosts

Collect snapshots then compare:

  # Capture from multiple hosts
  ssh web1 dsd health --json > web1.json
  ssh web2 dsd health --json > web2.json
  ssh web3 dsd health --json > web3.json
  dsd compare web1.json web2.json web3.json

  # Or pipe directly
  dsd health --json | ssh web2 'cat - <(dsd health --json)' | dsd compare

  # Compare against a golden baseline
  dsd health --json > golden.json
  # ... later ...
  dsd health --json | dsd compare golden.json -`,
	Args: cobra.MinimumNArgs(0),
	RunE: runCompare,
}

func init() {
	rootCmd.AddCommand(compareCmd)
	compareCmd.Flags().Bool("plain", false, "plain text output")
	compareCmd.Flags().Bool("all", false, "show all checks, not just differing ones")
}

func runCompare(cmd *cobra.Command, args []string) error {
	plain, _ := cmd.Flags().GetBool("plain")
	showAll, _ := cmd.Flags().GetBool("all")

	snapshots, err := loadCompareSnapshots(args)
	if err != nil {
		return err
	}
	if len(snapshots) < 2 {
		fmt.Fprintln(os.Stderr, "dsd: compare: need at least 2 snapshots to compare")
		fmt.Fprintln(os.Stderr, "    usage: dsd compare host1.json host2.json ...")
		os.Exit(1)
	}

	printCompare(snapshots, plain, showAll)
	return nil
}

// loadCompareSnapshots reads JSON snapshots from files and/or stdin ("-").
func loadCompareSnapshots(args []string) ([]*compareSnapshot, error) {
	var snapshots []*compareSnapshot

	// No args — read from stdin
	if len(args) == 0 {
		snaps, err := readCompareStream(os.Stdin)
		if err != nil {
			return nil, fmt.Errorf("reading stdin: %w", err)
		}
		return snaps, nil
	}

	for _, arg := range args {
		if arg == "-" {
			snaps, err := readCompareStream(os.Stdin)
			if err != nil {
				return nil, fmt.Errorf("reading stdin: %w", err)
			}
			snapshots = append(snapshots, snaps...)
			continue
		}
		f, err := os.Open(arg) // #nosec G304 -- user-provided path
		if err != nil {
			return nil, fmt.Errorf("cannot open %q: %w", arg, err)
		}
		snaps, err := readCompareStream(f)
		f.Close() //nolint:errcheck
		if err != nil {
			return nil, fmt.Errorf("cannot parse %q: %w", arg, err)
		}
		snapshots = append(snapshots, snaps...)
	}
	return snapshots, nil
}

// maxCompareStreamBytes caps how much a single compare input stream (stdin or
// a file argument, potentially several newline-delimited snapshots from a
// remote/untrusted source) will read into memory. Generous enough for a large
// multi-host stream while still refusing to buffer an unbounded amount of
// memory for a corrupted or maliciously large input.
const maxCompareStreamBytes = 128 * 1024 * 1024 // 128MiB

// readCompareStream reads one or more concatenated or newline-delimited JSON
// objects from r. A single object is a stream of one. Every document must be a
// dsd report (see requireReportShape); any other value, or any syntax error
// after a snapshot, fails the whole read, so a broken stream never shortens the
// host list.
func readCompareStream(r io.Reader) ([]*compareSnapshot, error) {
	data, err := readCapped(r, maxCompareStreamBytes)
	if err != nil {
		return nil, err
	}
	var out []*compareSnapshot
	dec := json.NewDecoder(bytes.NewReader(data))
	for n := 1; ; n++ {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}
		if err := requireReportShape(raw, "checks"); err != nil {
			return nil, fmt.Errorf("document %d: %w", n, err)
		}
		var s compareSnapshot
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("document %d: %w", n, err)
		}
		if _, err := source.SanitizeTree(&s); err != nil {
			return nil, err
		}
		out = append(out, &s)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid JSON snapshots found")
	}
	return out, nil
}

// requireReportShape rejects a JSON value that is not a dsd report: it must be
// an object that has each of the listed keys as a non-null array ("checks") or
// non-empty string ("verdict"). Go's decoder takes any object (and null) for a
// struct, so "{}" or an error document such as {"error":"denied"} would
// otherwise read as a host with no checks. A key that is present but empty
// (a clean host has "insights": []) is accepted; only an absent key fails.
func requireReportShape(raw []byte, keys ...string) error {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return fmt.Errorf("not a dsd health report (expected a JSON object)")
	}
	for _, k := range keys {
		v := bytes.TrimSpace(obj[k])
		want := byte('[')
		if k == "verdict" {
			want = '"'
		}
		if len(v) == 0 || v[0] != want || (want == '"' && string(v) == `""`) {
			return fmt.Errorf("not a dsd health report (missing %q)", k)
		}
	}
	return nil
}

// printCompare renders the comparison matrix.
func printCompare(snaps []*compareSnapshot, plain, showAll bool) {
	sep := strings.Repeat("─", 60)

	// Header
	fmt.Printf("\n%s\n", sep)
	fmt.Printf("Fleet comparison — %d hosts\n", len(snaps))
	fmt.Printf("%s\n\n", sep)

	// Host list with timestamp
	for i, s := range snaps {
		ts := s.Timestamp
		if len(ts) > 19 {
			ts = ts[:19]
		}
		fmt.Printf("  [%d] %s  (%s)\n", i+1, output.SanitizeControl(s.Hostname), output.SanitizeControl(ts))
	}
	fmt.Println()

	// Build check index: checkName → []status (one per host)
	allChecks := collectCheckNames(snaps)
	statusMatrix := buildStatusMatrix(snaps, allChecks)

	// Classify checks
	type row struct {
		name     string
		statuses []string
		differs  bool
	}
	rows := make([]row, 0, len(allChecks))
	for _, name := range allChecks {
		statuses := statusMatrix[name]
		differs := statusesDiffer(statuses)
		rows = append(rows, row{name, statuses, differs})
	}

	// Count diverging checks
	diverging := 0
	for _, r := range rows {
		if r.differs {
			diverging++
		}
	}

	if diverging == 0 {
		fmt.Println("✅  All checks identical across all hosts")
	} else {
		fmt.Printf("⚠️   %d check(s) differ across hosts\n\n", diverging)
	}

	// Print matrix
	fmt.Printf("%-20s", "CHECK")
	for i, s := range snaps {
		label := output.SanitizeControl(s.Hostname)
		if len(label) > 12 {
			label = label[:12]
		}
		fmt.Printf("  %-12s", fmt.Sprintf("[%d]%s", i+1, label))
	}
	fmt.Println()
	fmt.Println(strings.Repeat("─", 20+len(snaps)*14))

	for _, r := range rows {
		if !showAll && !r.differs {
			continue
		}
		marker := "  "
		if r.differs {
			marker = "← "
		}
		fmt.Printf("%s%-18s", marker, output.SanitizeControl(r.name))
		for _, s := range r.statuses {
			styled := statusSymbol(s, plain)
			fmt.Printf("  %-12s", styled)
		}
		fmt.Println()
	}

	if !showAll && diverging == 0 {
		fmt.Printf("\n(use --all to show all %d checks)\n", len(allChecks))
	} else if !showAll {
		fmt.Printf("\n(showing %d diverging checks — use --all to see all %d)\n", diverging, len(allChecks))
	}

	// Outlier detection — which host has the most unique bad statuses
	printOutlierAnalysis(snaps, statusMatrix, allChecks, plain)
}

func collectCheckNames(snaps []*compareSnapshot) []string {
	seen := make(map[string]bool)
	var names []string
	for _, s := range snaps {
		for _, c := range s.Checks {
			if !seen[c.Name] {
				seen[c.Name] = true
				names = append(names, c.Name)
			}
		}
	}
	sort.Strings(names)
	return names
}

func buildStatusMatrix(snaps []*compareSnapshot, checks []string) map[string][]string {
	m := make(map[string][]string, len(checks))
	for _, name := range checks {
		statuses := make([]string, len(snaps))
		for i, s := range snaps {
			statuses[i] = "—" // not present on this host
			found := false
			for _, c := range s.Checks {
				if c.Name != name {
					continue
				}
				// A name listed twice shows the worst status, not the first.
				if !found || compareStatusRank(c.Status) > compareStatusRank(statuses[i]) {
					statuses[i] = c.Status
				}
				found = true
			}
		}
		m[name] = statuses
	}
	return m
}

// compareStatusRank orders statuses for a check name that a snapshot lists more
// than once: CRIT, then WARN and ERROR, then any status dsd does not define (it is not
// known to be fine), then INFO, then OK. Ties keep the first one listed.
func compareStatusRank(status string) int {
	switch status {
	case "CRIT":
		return 4
	case "WARN", "ERROR":
		return 3
	case "INFO":
		return 1
	case "OK":
		return 0
	}
	return 2
}

func statusesDiffer(statuses []string) bool {
	if len(statuses) == 0 {
		return false
	}
	first := statuses[0]
	for _, s := range statuses[1:] {
		if s != first {
			return true
		}
	}
	return false
}

func statusSymbol(status string, plain bool) string {
	if plain {
		return output.SanitizeControl(status)
	}
	switch status {
	case "OK":
		return "✅ OK"
	case "WARN":
		return "⚠️  WARN"
	case "CRIT":
		return "❌ CRIT"
	case "INFO":
		return "ℹ️  INFO"
	default:
		return output.SanitizeControl(status)
	}
}

// printOutlierAnalysis finds the host that diverges most from the majority.
func printOutlierAnalysis(snaps []*compareSnapshot, matrix map[string][]string, checks []string, _ bool) {
	if len(snaps) < 3 {
		return // outlier detection needs at least 3 hosts
	}

	// Score each host: how many checks does it have a unique status for?
	scores := make([]int, len(snaps))
	for _, name := range checks {
		statuses := matrix[name]
		// Count frequency of each status
		freq := make(map[string]int)
		for _, s := range statuses {
			freq[s]++
		}
		// If a host has a status no other host has, it's an outlier for this check
		for i, s := range statuses {
			if freq[s] == 1 {
				scores[i]++
			}
		}
	}

	maxScore := 0
	outlierIdx := -1
	for i, score := range scores {
		if score > maxScore {
			maxScore = score
			outlierIdx = i
		}
	}

	if outlierIdx >= 0 && maxScore > 0 {
		fmt.Printf("\n⚠️   Outlier: [%d] %s differs on %d check(s)\n",
			outlierIdx+1, output.SanitizeControl(snaps[outlierIdx].Hostname), maxScore)
	}
}
