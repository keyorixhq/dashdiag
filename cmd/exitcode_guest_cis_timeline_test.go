package cmd

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/analysis"
	"github.com/keyorixhq/dashdiag/internal/models"
)

// The cloud, guest, cis and timeline subcommands record their exit code like
// every other subcommand: WARN or an unverified check is 1, CRIT is 2, a
// needs-root read skipped by a non-root run does not floor it.

func withCleanExit(t *testing.T) {
	t.Helper()
	saved := pendingExitCode
	pendingExitCode = 0
	t.Cleanup(func() { pendingExitCode = saved })
}

func TestCloudCommandsRecordExitCode(t *testing.T) {
	cases := []struct {
		name string
		run  func()
		want int
	}{
		{"aws clean", func() { recordAWSExit(&models.AWSInfo{IsEC2: true, IMDSChecked: true, RebalanceChecked: true}) }, 0},
		{"aws nothing checked", func() { recordAWSExit(&models.AWSInfo{IsEC2: true}) }, 1},
		{"aws warn", func() { recordAWSExit(ec2Info()) }, 1},
		{"aws unverified", func() { recordAWSExit(&models.AWSInfo{IsEC2: true, EBSReadAttempted: true, EBSReadFailed: true}) }, 1},
		{"azure clean", func() {
			recordAzureExit(&models.AzureInfo{IsAzure: true, HasVF: true,
				AN:               []models.ANIface{{VF: "enP1s2", Driver: "mlx5_core", Synthetic: "eth0", Bonded: true, Up: true}},
				WAAgentInstalled: true, WAAgentRunning: true, TimeSyncChecked: true, UsesHyperVPTP: true, DisksChecked: true})
		}, 0},
		{"azure warn", func() { recordAzureExit(azureVMInfo()) }, 1},
		{"gcp warn", func() { recordGCPExit(gceInfo()) }, 1},
		{"oci clean", func() {
			recordOCIExit(&models.OCIInfo{IsOCI: true, Shape: "VM.Standard3.Flex",
				IMDSChecked: true, AgentChecked: true, AgentInstalled: true, AgentRunning: true, AgentUpdaterRunning: true,
				TimeSyncChecked: true, UsesOCITimeSync: true, TimeSynced: true})
		}, 0},
		{"oci warn", func() { recordOCIExit(ociInstanceInfo()) }, 1},
		{"vmware warn", func() { recordVMwareExit(tenantVMwareInfo()) }, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withCleanExit(t)
			tc.run()
			if pendingExitCode != tc.want {
				t.Fatalf("exit code = %d, want %d", pendingExitCode, tc.want)
			}
		})
	}
}

// TestGuestExitCodeFromInsights covers the verdict classes through the same
// recorder `dsd guest` and the `--report-html` path use on a view's insights.
func TestGuestExitCodeFromInsights(t *testing.T) {
	cases := []struct {
		name string
		ins  []models.Insight
		want int
	}{
		{"ok", []models.Insight{{Level: "INFO", Message: "all fine"}}, 0},
		{"warn", []models.Insight{{Level: "WARN", Message: "w"}}, 1},
		{"crit", []models.Insight{{Level: "WARN", Message: "w"}, {Level: "CRIT", Message: "c"}}, 2},
		{"unverified", []models.Insight{{Level: "INFO", Message: "u", Unverified: true}}, 1},
		{"needs-root unverified, non-root run", []models.Insight{{Level: "INFO", Message: "u", Unverified: true, NeedsRoot: true}}, 0},
		{"container, real heuristics", analysis.ContainerGuestInsights(misconfiguredContainer()), 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withCleanExit(t)
			recordWorstInsight(tc.ins)
			if pendingExitCode != tc.want {
				t.Fatalf("exit code = %d, want %d", pendingExitCode, tc.want)
			}
		})
	}
}

func TestCISExitCode(t *testing.T) {
	res := func(s models.CISStatus, unverified bool) models.CISReport {
		return models.CISReport{Results: []models.CISResult{
			{ID: "1.1", Status: models.CISPass},
			{ID: "1.2", Status: s, Unverified: unverified},
		}}
	}
	cases := []struct {
		name   string
		report models.CISReport
		want   int
	}{
		{"all pass", res(models.CISPass, false), 0},
		{"manual", res(models.CISManual, false), 0},
		{"not applicable", res(models.CISNotApplicable, false), 0},
		{"skipped, prerequisite absent", res(models.CISSkipped, false), 0},
		{"fail", res(models.CISFail, false), 1},
		{"unverified", res(models.CISSkipped, true), 1},
		{"empty", models.CISReport{}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := cisExitCode(tc.report); got != tc.want {
				t.Fatalf("cisExitCode = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestTimelineExitCode(t *testing.T) {
	cases := []struct {
		name string
		info models.TimelineInfo
		root bool
		want int
	}{
		{"clean", models.TimelineInfo{}, true, 0},
		{"warn events", models.TimelineInfo{WarnCount: 2}, false, 1},
		{"crit events", models.TimelineInfo{WarnCount: 2, CritCount: 1}, false, 2},
		{"sources unavailable, root", models.TimelineInfo{SourcesUnavailable: true, UnreadSources: []string{"journald", "kernel log"}}, true, 1},
		{"one source unread, root", models.TimelineInfo{UnreadSources: []string{"kernel log"}}, true, 1},
		{"sources unavailable, non-root", models.TimelineInfo{SourcesUnavailable: true, UnreadSources: []string{"journald", "kernel log"}}, false, 0},
		{"one source unread, non-root", models.TimelineInfo{UnreadSources: []string{"kernel log"}}, false, 0},
		{"crit outranks unread source", models.TimelineInfo{CritCount: 1, UnreadSources: []string{"kernel log"}}, true, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := timelineExitCode(&tc.info, tc.root); got != tc.want {
				t.Fatalf("timelineExitCode = %d, want %d", got, tc.want)
			}
		})
	}
}
