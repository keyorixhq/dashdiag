package models

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The "unverified signal" surface: struct-field names (usually bool) that encode
// "we could NOT measure this" — the input to the false-OK bug class (a green OK
// rendered when nothing was actually checked; see cmd/falseok_verdict_test.go and
// the recurring fleet-review fixes). This test is a COMPLETENESS TRIPWIRE, not a
// correctness proof: it fails when a NEW such field appears in internal/models
// without a line in guardedUnverifiedSignals, forcing the author to consciously
// decide how it is guarded (a standalone-renderer case in
// cmd/falseok_verdict_test.go, or a note that it only feeds a health heuristic
// that folds to INFO/WARN). It does NOT prove the guard is correct — that is the
// per-case tests' job. Why it exists: #575/#576 regressed because a false-OK fix
// landed in the heuristic but the matching field's RENDERER path was silently left
// unguarded, and nothing flagged the omission.
var unverifiedSignalRe = regexp.MustCompile(`(Verified|Unverified|Unreadable|Queried|Reachable|ScanFailed|ReadFailed|NeedsRoot|NeedRoot|ScanOK|Checked|Measured)$`)

// guardedUnverifiedSignals maps "TypeName.FieldName" → how that signal is
// accounted for (the test/heuristic that prevents a green OK when it is set). Add a
// line when you add such a field. A note is a factual pointer, not a correctness
// certificate — the linked test is.
var guardedUnverifiedSignals = map[string]string{
	// Standalone renderers that can show an all-clear — guarded case-by-case in
	// cmd/falseok_verdict_test.go (the renderer must not print its green line when
	// the signal is unset).
	// Run-level coverage counters (DD-COVERAGE-1): output tallies derived by
	// render.Coverage, not collector signals. A not-checked item can never read as
	// checked: render/coverage_test.go + TestGuardC_* (render/coverage_guard_test.go).
	"CoverageSummary.Checked":                  "render/coverage_guard_test.go TestGuardC_EveryCollectorResolvesToOneCoverage (an errored or unverified collector is never counted here)",
	"CoverageSummary.NotChecked":               "render/coverage_test.go TestCoverageMatchesVerdict (equals Verdict.NotRun+Skipped) + render/coverage_guard_test.go",
	"K8sInfo.APIReachable":                     "cmd/falseok_verdict_test.go (k8s renderer) + analysis/pve_apireachable_test.go",
	"TLSUncheckable.NeedsRoot":                 "cmd/tls_glob_test.go TestUnreadableDirResults_NonRootNeedsRoot (non-root denied scan dir lands in uncheckable[] with needs_root and a non-ok status; never 'no certificates')",
	"K8sInfo.EventsUnreadable":                 "analysis/heuristics_deep_test.go TestCheckK8sWorkloadsAndEvents_UnreadableQueriesAreUnverified (forbidden events list → Unverified INFO, independent of APIReachable)",
	"K8sInfo.PodsUnreadable":                   "analysis/heuristics_deep_test.go TestCheckK8sWorkloadsAndEvents_PodsUnreadableIsUnverified (forbidden pod list → Unverified INFO, not '0 pods / all healthy')",
	"K8sInfo.PVCsUnreadable":                   "analysis/heuristics_deep_test.go TestCheckK8sWorkloadsAndEvents_UnreadableQueriesAreUnverified (forbidden PVC list → Unverified INFO, not '0 unbound')",
	"K8sInfo.WorkloadsUnreadable":              "analysis/heuristics_deep_test.go TestCheckK8sWorkloadsAndEvents_UnreadableQueriesAreUnverified (forbidden deploy/statefulset list → Unverified INFO, not '0 down')",
	"CronInfo.FailureScanOK":                   "cmd/falseok_verdict_test.go (cron) + analysis/cron_logs_unverified_test.go",
	"LogsInfo.ErrorCountUnverified":            "cmd/falseok_verdict_test.go (logs) + analysis/cron_logs_unverified_test.go",
	"LogsInfo.NeedsRoot":                       "cmd/falseok_verdict_test.go (logs non-root)",
	"LogsInfo.KmsgUnreadable":                  "analysis/heuristics_round3_test.go TestCheckLogs_KmsgUnreadableIsUnverified + TestCheckLogs_KmsgUnreadableDoesNotClaimZeroOOMKills; collectors/logs_linux_collectors_test.go TestParseKmsg_UnreadableSetsSentinel (C2: derived from the real /dev/kmsg open error, not os.Getuid() — NeedsRoot above is a euid-only proxy that stays false on a root run a seccomp/LSM policy still blocks)",
	"LogsInfo.CrashLoopsUnverified":            "analysis/logs_subpath_unverified_test.go (systemctl failure on a systemd host → one Unverified INFO naming the sub-check)",
	"LogsInfo.CrashFilesUnreadable":            "analysis/logs_subpath_unverified_test.go (unlistable /var/crash, coredump or pstore dir → Unverified INFO)",
	"LogsInfo.JournalSizeUnreadable":           "analysis/logs_subpath_unverified_test.go (unlistable journal dir → Unverified INFO, not a measured 0 GB)",
	"LogsInfo.JournalCorruptUnverified":        "analysis/logs_subpath_unverified_test.go (unverifiable archived journals → Unverified INFO, not 'not corrupt')",
	"LogsInfo.ErrorScanFailed":                 "analysis/cron_logs_unverified_test.go (scan-failed → not 'none')",
	"ServicesDeepInfo.FailedUnitsQueried":      "cmd/falseok_verdict_test.go (services deep)",
	"ServicesDeepInfo.MaskedUnitsQueried":      "cmd/falseok_verdict_test.go TestServicesDeepMaskedNotQueriedNotNone (a failed masked-units query must not render the green 'none')",
	"ServicesDeepInfo.JournalVerifyUnverified": "cmd/falseok_verdict_test.go TestServicesDeepJournalUnverifiedNotHealthy (unverifiable archived journals must not render the green 'healthy')",
	"ServicesDeepInfo.SSHDStatusUnverified":    "cmd/falseok_verdict_test.go TestServicesDeepSSHDUnverifiedNotNone (a suppressed sshd@ instance's unreadable exit status must not render the same green 'none' a genuinely-clean host gets)",
	"SystemdInfo.SSHDStatusUnverified":         "analysis/heuristics_round2_test.go TestCheckSystemd_SSHDStatusUnverified (INFO, not a silent fold into 'no non-benign sshd@ failures')",
	"CVEAllResult.ScanFailed":                  "cmd/falseok_verdict_test.go (cve) + collectors/cve_stale_metadata_test.go",
	"CVEAllResult.KEVCatalogReadFailed":        "analysis/heuristics_cve_test.go TestCheckCVEHealth_KEVCatalogReadFailed (a present-but-broken KEV catalog discloses an additional INFO alongside whatever severity insight the plain package-manager rating produces, never a silent drop of the KEV cross-reference)",

	// dsd security — renderer shares health's verdict via the heuristic.
	"SecurityInfo.NeedsRoot":                    "analysis/heuristics_security_full_test.go + cmd/security_falseok_test.go",
	"SecurityInfo.PortsNeedRoot":                "analysis/heuristics_security_full_test.go (ports → 'run as root')",
	"SecurityInfo.ShadowUnreadable":             "analysis/mac_shadow_unverified_test.go + cmd/security_falseok_test.go",
	"SecurityInfo.SudoersUnreadable":            "cis/rules_test.go (5.3.4 sudo-nopasswd rule: SudoersUnreadable → CISSkipped, never false-OK)",
	"SecurityInfo.FailedLoginsUnreadable":       "analysis/failedlogins_pam_unverified_test.go",
	"SecurityInfo.PAMFailuresUnreadable":        "analysis/failedlogins_pam_unverified_test.go",
	"SecurityInfo.SSHConfigUnreadable":          "cis/ssh_unverified_test.go + cmd/security_falseok_test.go",
	"SecurityInfo.FirewallUnreadable":           "collectors/firewall_barename_linux_test.go (nft unreadable → INFO)",
	"SecurityInfo.FirewallConfigOnlyUnverified": "collectors/security_linux_firewall_test.go TestDetectNFTables_ConfigFileFallback + cmd/security_report_test.go (FIXED: nft absent + on-disk config now discloses unverified instead of a false FirewallActive=true)",
	"SecurityInfo.AuditRulesUnreadable":         "cis/rules_test.go TestEvaluate_AuditUnreadableNotFailed (4.1.1 non-root → Skipped, not Fail) + collectors/medium_low_linux_test.go TestAuditRulesFromOutput",
	"SecurityInfo.AppArmorDenialsUnreadable":    "analysis/heuristics_security_full_test.go TestCheckAppArmorDenials_Unreadable + cmd/security_selinux_apparmor_test.go TestPrintAppArmorSectionUnreadable (a genuine journalctl scan failure, distinct from its own exit-1 zero-matches convention, → INFO/❓, never the same green 'No denials' a genuinely-audited-clean host gets)",
	"SecurityInfo.AIDEDBUnreadable":             "analysis/heuristics_security_full_test.go TestCheckSecurityAuditGaps_AIDEDBUnreadable (internal-models-11-05: AIDE db path exists but unreadable, non-root, → additive INFO alongside the existing 'never initialised' WARN, correcting the remediation from 'aide --init' to 'run as root')",
	"SecurityInfo.SupportconfigUnreadable":      "analysis/heuristics_security_full_test.go TestCheckSecurityAuditGaps_SupportconfigUnreadable (internal-models-11-05: /var/log unreadable, non-root, while searching for supportconfig archives → additive INFO alongside the existing 'never run' INFO)",
	"AuditInfo.AuditLogSizeUnreadable":          "analysis/heuristics_round6_test.go TestCheckAuditd (non-root → INFO, not a silent 0-size OK)",
	"AuditInfo.RulesUnreadable":                 "analysis/heuristics_security.go checkAuditd (FIXED: auditctl -l failure now emits an explicit INFO instead of a silent rules_loaded=0)",
	"AuditInfo.EventsUnreadable":                "analysis/heuristics_security.go checkAuditd (FIXED: ausearch failure now emits an explicit INFO instead of a silent events_last_1h=0)",

	// Storage — heuristic folds an unreadable read to INFO/WARN, never OK.
	"CephInfo.NeedsRoot":                       "analysis/heuristics_round3_test.go (configured+non-root → INFO, not false 'unreachable' CRIT)",
	"DiskInfo.ZFSListReadFailed":               "analysis/zfs_btrfs_unverified_test.go",
	"ZFSInfo.ListReadFailed":                   "analysis/zfs_btrfs_unverified_test.go",
	"ZFSPool.StatusReadFailed":                 "analysis/zfs_btrfs_unverified_test.go + heuristics_security_storage_test.go",
	"BtrfsVolume.DevReadUnverified":            "collectors/btrfs_linux_test.go + analysis/heuristics_round2_test.go (BUG-070)",
	"LVMInfo.LVReadFailed":                     "analysis/san_unverified_test.go",
	"LVMInfo.VGReadFailed":                     "analysis/san_unverified_test.go",
	"LVMInfo.PVReadFailed":                     "analysis/san_unverified_test.go",
	"LVMInfo.RaidReadFailed":                   "analysis/heuristics_round7_test.go",
	"InfiniBandInfo.ReadFailed":                "analysis/heuristics_round5_test.go TestCheckInfiniBand_ReadFailedNotSilentlyAbsent (/sys/class/infiniband unreadable → INFO, not folded into the same silence as no IB hardware)",
	"NVMeInfo.DrivesListUnreadable":            "analysis/checks_never_silent_test.go (checkNVMe row) + heuristics_gapfill12_test.go TestCheckNVMe_DrivesListUnreadable (macOS diskutil list failure → INFO, not folded into the same silence as no drives)",
	"DiskInfo.DrivesListUnreadable":            "analysis/checks_never_silent_test.go (checkDiskExtras row) + heuristics_storage_disk_drives_unreadable_test.go TestCheckDiskExtras_DrivesListUnreadable (macOS diskutil list failure → INFO, not folded into the same silence as no physical drives)",
	"NetworkInfo.SockstatUnreadable":           "analysis/checks_never_silent_test.go (checkNetwork row) + heuristics_network_tcp_unreadable_test.go TestCheckNetwork_SockstatUnreadable (/proc/net/sockstat read failure → INFO, not folded into the same silence as 0 TIME_WAIT sockets)",
	"NetworkInfo.InterfacesUnreadable":         "analysis/medium_gaps_unverified_test.go TestCheckNetwork_InterfacesAndConnectionsUnreadable (unreadable interface list → Unverified INFO, not an empty list)",
	"NetworkInfo.ConnectionsUnreadable":        "analysis/medium_gaps_unverified_test.go TestCheckNetwork_InterfacesAndConnectionsUnreadable (unreadable TCP table → Unverified INFO, not CloseWaitCount=0)",
	"ProcessInfo.ListUnreadable":               "analysis/medium_gaps_unverified_test.go TestCheckProcesses_RestrictedAndUnreadableListAreUnverified (ps failure → Unverified INFO, not 0 zombie)",
	"RancherInfo.ServerUnreadable":             "analysis/medium_gaps_unverified_test.go TestCheckRancher_UnreadableDeploymentsAreUnverified (forbidden/timeout on the rancher deployment → Unverified INFO, not 0/0 replicas)",
	"RancherInfo.WebhookUnreadable":            "analysis/medium_gaps_unverified_test.go TestCheckRancher_UnreadableDeploymentsAreUnverified (forbidden/timeout on rancher-webhook → Unverified INFO)",
	"KdumpInfo.StateUnverified":                "analysis/low_gaps_unverified_test.go TestCheckKdump_StateUnverified (no systemctl answer → Unverified INFO, not 'disabled')",
	"TunedInfo.StateUnverified":                "analysis/low_gaps_unverified_test.go TestCheckTuned_StateUnverified (unreadable state/profile → Unverified INFO)",
	"ThermalInfo.SensorUnreadable":             "analysis/low_gaps_unverified_test.go TestCheckThermal_SensorUnreadable (driver found, input unreadable → Unverified INFO, not skipped as no data)",
	"ContainerdInfo.NamespacesUnreadable":      "analysis/low_gaps_unverified_test.go TestCheckContainerd_UnreadableNamespacesAndCounts (ctr namespaces list failure → Unverified INFO, not an idle containerd)",
	"ContainerdInfo.ContainerCountsUnreadable": "analysis/low_gaps_unverified_test.go TestCheckContainerd_UnreadableNamespacesAndCounts (per-namespace listing failure → Unverified INFO)",
	"KVMGuestInfo.StealUnreadable":             "analysis/low_gaps_unverified_test.go TestCheckKVMGuest_StealUnreadable (unreadable /proc/stat → Unverified INFO, not 0% steal)",
	"SwapInfo.SwapsUnreadable":                 "analysis/low_gaps_unverified_test.go TestCheckSwap_UnreadableIsUnverified (/proc/swaps read failure → Unverified INFO, not 0% used)",
	"SwapInfo.ZramUnreadable":                  "analysis/low_gaps_unverified_test.go TestCheckSwap_UnreadableIsUnverified (zram read failure → Unverified INFO)",
	"NFSInfo.StatsUnreadable":                  "analysis/low_gaps_unverified_test.go TestCheckNFS_StatsUnreadable (rpc stats read failure → Unverified INFO, not zero retransmits)",
	"HealthDeepInfo.MemDetailUnreadable":       "analysis/low_gaps_unverified_test.go TestCheckHealthDeep_MemDetailUnreadable (meminfo read failure → Unverified INFO, not an empty dirty-page queue)",
	"CronInfo.QualityScanUnreadable":           "analysis/low_gaps_unverified_test.go TestCheckCron_QualityScanUnreadable (root-only crontab/dir unreadable → Unverified INFO, not no quality issues)",
	"NetworkInfo.NetstatUnreadable":            "analysis/checks_never_silent_test.go (checkNetwork row) + heuristics_network_tcp_unreadable_test.go TestCheckNetwork_NetstatUnreadable (/proc/net/netstat read failure → INFO, not folded into the same silence as a genuinely quiet TCP stack)",
	"ElasticsearchInfo.IdentityUnverified":     "analysis/checks_never_silent_test.go (checkElasticsearch row) + heuristics_es_test.go TestCheckElasticsearch_IdentityUnverified (unconfirmed process identity on :9200 → INFO disclosed even on a reported-green status, not folded into the same silence a spoofed-healthy response would otherwise get)",
	"AlertmanagerInfo.IdentityUnverified":      "analysis/checks_never_silent_test.go (checkAlertmanager row) + heuristics_alertmanager_identity_test.go (unconfirmed process identity on :9093 → INFO disclosure)",
	"EnvoyInfo.IdentityUnverified":             "analysis/checks_never_silent_test.go (checkEnvoy row) + heuristics_envoy_identity_test.go (unconfirmed process identity on :9901 → INFO disclosure, plus an UpstreamsHealthy>UpstreamsTotal plausibility guard)",
	"GrafanaInfo.IdentityUnverified":           "analysis/checks_never_silent_test.go (checkGrafana row) + heuristics_grafana_identity_test.go (unconfirmed process identity on :3000 → INFO disclosure)",
	"VaultInfo.IdentityUnverified":             "analysis/checks_never_silent_test.go (checkVault row) + heuristics_vault_identity_test.go (unconfirmed process identity on :8200 → INFO disclosure)",
	"RAIDInfo.ReadFailed":                      "analysis/heuristics_storage_raid_readfailed_test.go TestCheckRAID_ReadFailedNotSilentlyAbsent (/proc/mdstat unreadable → INFO, not folded into the same silence as no RAID configured)",
	"HBAPort.CountersUnreadable":               "analysis/heuristics_round4_test.go TestCheckHBA (unreadable link/sync/signal counters → INFO, not folded into the same silence as a genuinely quiet fabric)",
	"LVMInfo.PresenceReadFailed":               "analysis/san_unverified_test.go TestLVMPresenceCheckFailedNotSilentlyAbsent + cmd/disk_report_test.go TestPrintDiskLVM + cmd/disk_issues_test.go TestDiskHasUnverifiedReads",
	"DRBDInfo.Unverified":                      "analysis/san_unverified_test.go (DRBD 9 non-root → INFO 'needs root', not silent omission)",
	"ISCSIInfo.NeedsRoot":                      "analysis/san_unverified_test.go (active sessions unreadable non-root → INFO, not silent)",
	"FilesystemInfo.BusyCheckNeedsRoot":        "analysis/heuristics_disk_busy_test.go (TestCheckDisk_BusyProcessHints_NeedsRoot: non-root busy-process scan → explicit caveat hint, not a silent 'no processes found')",

	// PVE — API/section verified flags; folded by the PVE heuristic.
	"PVEInfo.APIReachable":      "analysis/pve_apireachable_test.go",
	"PVEInfo.NeedsRoot":         "analysis/pve_apireachable_test.go + pve_unverified_test.go",
	"PVEInfo.StoragesVerified":  "analysis/pve_unverified_test.go",
	"PVEInfo.TasksVerified":     "analysis/pve_unverified_test.go",
	"PVEInfo.BackupVerified":    "analysis/pve_unverified_test.go + heuristics_round5_test.go",
	"PVEInfo.HAVerified":        "analysis/pve_unverified_test.go",
	"PVEInfo.SnapshotsVerified": "analysis/heuristics_pve_extras_test.go TestCheckPVE_SnapshotsUnverified",
	"PVEInfo.GuestsVerified":    "analysis/pve_unverified_test.go + heuristics_round5_test.go TestCheckPVEBackups_GuestsUnverifiedNotSilentlyVoidsAudit",
	"PVEInfo.BridgesVerified":   "cmd/pve.go printPVEBridges (dsd pve-only rendering; bridges have no separate analysis-layer check)",

	// Cloud / virt / other — heuristic folds the unmeasured state to INFO/WARN.
	"AWSInfo.EBSNeedsRoot":              "analysis/heuristics_aws_test.go (non-root EBS read → INFO)",
	"AWSInfo.ENAReadFailed":             "analysis/heuristics_aws_test.go TestCheckAWS_ENAReadFailedIsUnverified (ethtool -S failure -> one Unverified INFO, no 'ENA allowances clean')",
	"AWSInfo.EBSReadFailed":             "analysis/heuristics_aws_test.go (sibling of EBSNeedsRoot)",
	"AWSInfo.EBSDeltaReadFailed":        "analysis/heuristics_gapfill7_test.go TestCheckAWS_EBSDeltaReadFailed (internal-collectors-02-01: a failed second-sample read must not silently compute a false zero 'not currently throttled' delta)",
	"AWSInfo.ENADeltaReadFailed":        "collector-layer disclosure (internal-collectors-02-01, ENA half): a per-interface second-read failure now leaves that interface's ENAStats.Active nil (collectors/aws_linux.go enaComputeDelta) rather than a fabricated all-zero map — analysis/heuristics_aws.go awsENAInsights ALREADY treats nil Active as 'no delta available' and safely falls back to the Total since-boot INFO framing (never a false 'not currently throttled' WARN-suppression), and the analysis layer now also emits an Unverified INFO for it (analysis/heuristics_aws_test.go TestCheckAWS_ENADeltaReadFailedIsUnverified); see collectors/aws_linux_test.go TestEnaComputeDelta_InterfaceMissingFromSecond/_CounterMissingFromSecond for the collector-layer guard.",
	"KVMInfo.VMsUnreadable":             "collectors/kvm_pve_test.go + analysis/heuristics_round4_test.go",
	"GPUDevice.Unreadable":              "analysis (gpu all-zero/unreadable → not OK); see memory gpu-allzero-falseok-deferred",
	"NFSMount.ServerReachable":          "analysis (NFS reachability heuristic, net deep)",
	"CloudInitInfo.StatusUnverified":    "analysis/firmware_cloudinit_unverified_test.go",
	"SUSEConnectInfo.StatusUnverified":  "analysis/heuristics_round7_test.go TestCheckRHELSubscription_StatusUnverified + collectors/suseconnect_collector_test.go (unparseable subscription-manager output → INFO, not silent 'current')",
	"SteamOSInfo.UpdateServerReachable": "analysis/steamos_test.go + heuristics_round9_test.go",
	"ServiceResult.Reachable":           "service-collector heuristic (DEGRADED when unreachable; analysis/heuristics_round9_test.go)",
	"VaultInfo.Reachable":               "analysis/heuristics_vault.go checkVault (!Reachable → WARN, never silent OK)",
	"IPMIInfo.NeedsRoot":                "analysis/heuristics_round9_test.go (non-root BMC read → INFO 're-run as root', not a WARN) + collectors/ipmi_linux_test.go",
	"MySQLInfo.PeerVerified":            "collectors/socketpeer_linux_test.go + collectors/mysql_linux_test.go (SO_PEERCRED unverified/untrusted → metrics skipped with StatusReason, never a silent OK against an impostor listener)",
	"PostgresInfo.PeerVerified":         "collectors/socketpeer_linux_test.go + collectors/postgres_linux_test.go (SO_PEERCRED unverified/untrusted → metrics skipped with StatusReason, never a silent OK against an impostor listener)",

	// RHEL/Oracle maintenance — heuristic folds the unmeasured state to INFO, never OK.
	"ServiceRestartInfo.NeedsRoot":    "analysis/heuristics_maintenance_test.go (non-root partial /proc scan → INFO 'partial', not a clean OK)",
	"KspliceInfo.CheckUnverified":     "analysis/heuristics_maintenance_test.go (uptrack status unread → INFO 'could not be read', not OK)",
	"KernelPatchInfo.CheckUnverified": "analysis/heuristics_maintenance_test.go + collectors/maintenance_linux_test.go (BUG-088: SUSE zypp lock held the whole budget → INFO 'could not be determined', never a silent drop or 'Kernel OK')",
	"TransactionalInfo.Unverified": "analysis/heuristics_maintenance_test.go + collectors/maintenance_linux_test.go (found via " +
		"TestAllChecksRegistered's completeness guard: a failed btrfs subvolume get-default read — commonly " +
		"non-root, needs CAP_SYS_ADMIN — left RebootPending's false zero value indistinguishable from a " +
		"genuinely clean host; now → INFO 'could not verify', never a silent 'Transactional: OK')",

	// CIS benchmark — CISSkipped alone conflated "confirmed not applicable"
	// (rsync not installed) with "could not verify" (sshd_config unreadable,
	// non-root) across ~59 of ~132 skip sites in internal/cis/rules.go. Both
	// now carry Unverified; cmd/cis.go's renderers give it a distinct ❓ icon
	// and print the Finding (previously discarded for every skip, genuine or
	// not); the NIS2/BSI rollups (internal/cis/nis2.go, bsi.go) use it to
	// avoid reporting a plain "PASS" on compliance evidence for an
	// article/requirement where some sibling rules were never actually
	// checked.
	"CISResult.Unverified": "cmd/cis_test.go TestCisIcon (❓ vs ⏭️, and Finding is printed for both) + " +
		"internal/cis/rules_test.go (unverifiedr sites) + internal/cis/nis2_test.go/bsi_test.go (rollup Status " +
		"is \"UNVERIFIED\" not \"PASS\" when Pass>0 and a sibling is unverified)",
	"CISReport.Unverified": "internal/cis/rules_test.go TestEvaluate (tally of CISResult.Unverified==true results, " +
		"surfaced in cmd/cis.go's summary line as \"N unverified\" distinct from \"N skipped\")",

	// Insight.Unverified — the analysis-layer signal that a Level downgrade
	// (usually to INFO) reflects "couldn't measure this" rather than a genuine
	// finding. Set via analysis.unverifiedInsight() at every call site gated
	// on one of the model-level signals already registered above (NeedsRoot,
	// *Unreadable, *ReadFailed, etc.) — this registry line covers the shared
	// mechanism; the per-field lines above already point at each site's test.
	// Consumed by internal/baseline: BuildSnapshot copies it onto
	// CheckResult.Unverified, and ComputeDiff forces Improved=false on any
	// diff where either side is Unverified — see baseline_unverified_test.go.
	// Before this, a WARN/CRIT that became unmeasurable on a re-run (e.g.
	// non-root) read as a false "->INFO, Improved=true" recovery in
	// `dsd health --diff`, `dsd baseline diff`, and the MCP dsd_diff tool.
	"Insight.Unverified": "internal/baseline/baseline_unverified_test.go (ComputeDiff never marks an " +
		"unverified transition Improved) + internal/analysis/heuristics_unverified_insight_test.go " +
		"(unverifiedInsight sites carry Unverified through to the Insight)",

	// Insight.NeedsRoot refines Insight.Unverified for a read only root can do,
	// seen by a NON-root run (set via analysis.needsRootInsight, never as root).
	// It is the one deliberate exception to the verdict floor: such an insight
	// does not floor to WARN, but every output must still print the skip
	// ("needs root: N checks skipped — re-run with sudo") and none may say
	// healthy / all checks passed.
	"Insight.NeedsRoot": "internal/render/verdict_guard_test.go (TestGuardA_NeedsRootOnlyRunIsOKWithVisibleSkip: " +
		"every output names the skip and never says healthy; the needs-root-plus-another-unverified run is still " +
		"WARN) + internal/render/verdict_needsroot_test.go + internal/analysis/needsroot_test.go (root => plain Unverified)",

	// Hardware RAID controller CLIs are root-only; unread output must never read healthy.
	"HWRaidInfo.NeedsRoot":                 "analysis/heuristics_hwraid_test.go (TestCheckHWRaidHonestDegradation: controller CLI root-gated → INFO 're-run as root', never a clean OK or WARN/CRIT over unread state)",
	"HWRaidInfo.ReadFailed":                "analysis/heuristics_hwraid_test.go (TestCheckHWRaidHonestDegradation: CLI output unparseable → INFO 'treat as UNVERIFIED, not healthy')",
	"HWRaidController.BBUStatusUnreadable": "analysis/heuristics_hwraid_test.go TestCheckHWRaid_BBUStatusUnreadable (internal-collectors-16-02: a BBU/CacheVault entry present but its state field unreadable (schema drift) → INFO, distinct from no BBU fitted which stays silent)",

	// /proc/<pid>/io is gated to the owning user; a non-root sample can miss the
	// true top I/O consumer entirely.
	"HealthDeepInfo.TopIOProcsNeedsRoot": "analysis/correlate_deep_test.go (TestRuleIOWaitCulprit: partial visibility caveat appended to the culprit summary, never a silent unqualified attribution)",

	// /proc/<pid>/status and /proc/<pid>/stat are gated the same way, and glob()
	// silently omits other users' PID directories entirely under hidepid=2 (no
	// error raised) — TopProcs/TopCPUProcs rankings and TotalProcsMB can miss the
	// true top consumer with no signal unless disclosed at render.
	"HealthDeepInfo.TopProcsNeedsRoot":    "cmd/falseok_verdict_test.go (TestPrintTopProcsWithCgroup_NeedsRootCaveat: partial-visibility caveat printed above the top-memory table, never a silent unqualified ranking)",
	"HealthDeepInfo.TopCPUProcsNeedsRoot": "cmd/falseok_verdict_test.go (TestPrintTopCPUProcsWithCgroup_NeedsRootCaveat: partial-visibility caveat printed above the top-CPU table, never a silent unqualified ranking)",

	// K8s OS-layer — "*Checked" companions gate whether the paired field is a real
	// verdict or "not applicable/unknown". Audited 2026-07-08 alongside #742's live
	// root-vs-non-root validation: KubeForwardChecked/KubeServicesChecked/CNIChecked
	// are genuinely privilege-gated (iptables/nft/ipvsadm need CAP_NET_ADMIN;
	// /etc/cni/net.d, /opt/cni/bin are commonly root-only) and now disclosed via
	// OSLayerNeedsRoot; Kubelet/Containerd/FirewalldChecked are "not applicable"
	// gates (no node marker / service not active), correctly silent, no root would
	// help.
	"K8sOSLayer.KubeletChecked":       "analysis/heuristics_virt.go checkK8sNodeDaemons (gated, no verdict on kubectl-only client host — not privilege-related)",
	"K8sOSLayer.ContainerdChecked":    "analysis/heuristics_virt.go checkK8sNodeDaemons (same gate as KubeletChecked)",
	"K8sOSLayer.IPForwardChecked":     "analysis/heuristics_virt.go CheckK8sOSLayer (gated; /proc unreadable → unknown, not disabled)",
	"K8sOSLayer.KubeForwardChecked":   "analysis/heuristics_virt.go CheckK8sOSLayer (gated) + analysis/k8s_oslayer_unverified_test.go (OSLayerNeedsRoot discloses the privilege-gated cause)",
	"K8sOSLayer.KubeServicesChecked":  "analysis/heuristics_virt.go checkK8sServicesChain (gated) + analysis/k8s_oslayer_unverified_test.go (OSLayerNeedsRoot discloses the privilege-gated cause)",
	"K8sOSLayer.CNIChecked":           "analysis/heuristics_virt.go CheckK8sOSLayer (gated) + analysis/k8s_oslayer_unverified_test.go (OSLayerNeedsRoot discloses the privilege-gated cause)",
	"K8sOSLayer.FirewalldChecked":     "analysis/heuristics_virt.go checkK8sNodeDaemons (gated, no verdict when firewalld.service isn't active — not privilege-related)",
	"K8sOSLayer.FlannelCNIUnreadable": "analysis/k8s_oslayer_unverified_test.go (FIXED 2026-07-08: /etc/cni/net.d 0700 on a real pve01 host silently read FlannelInUse=false under non-root; now disclosed)",
	"K8sOSLayer.OSLayerNeedsRoot":     "analysis/k8s_oslayer_unverified_test.go (blanket INFO, mirrors SecurityInfo.NeedsRoot)",
	"K8sOSLayer.CertChecked":          "analysis/k8s_oslayer_unverified_test.go TestCertDirUnreadableIsInfo (companion of CertDirUnreadable; both false = neither candidate dir applies to this distro, correctly silent)",
	"K8sOSLayer.CertDirUnreadable":    "analysis/k8s_oslayer_unverified_test.go TestCertDirUnreadableIsInfo (FIXED: an existing-but-unreadable cert dir, e.g. 0700 k3s server/tls under non-root, now emits an explicit INFO instead of silently reading like 'not applicable')",

	// Cloud metadata "*Checked" — audited 2026-07-08. All are IMDS/metadata-server
	// probes or local config-file reads, none require root; Checked=false is a
	// legitimate "not applicable/unreachable" state, and every consuming heuristic
	// already gates on it (no false verdict). Left as-is — intentionally silent,
	// see e.g. TestCheckAzure_UnreadStorageProfileNotClaimedOK.
	"AWSInfo.IMDSChecked":            "analysis/heuristics_aws.go (gated; IMDS unreachable is normal off-AWS)",
	"AWSInfo.TimeSyncChecked":        "analysis/heuristics_aws.go (gated; local time-sync config absent is normal)",
	"AWSInfo.RebalanceChecked":       "analysis/heuristics_aws.go (gated; IMDS unreachable is normal)",
	"AWSInfo.ENAExpressChecked":      "analysis/heuristics_aws.go (gated; no ENA interface is normal off-AWS)",
	"AzureInfo.TimeSyncChecked":      "analysis/heuristics_azure.go (gated; local config absent is normal)",
	"AzureInfo.DisksChecked":         "analysis/heuristics_azure_test.go TestCheckAzure_UnreadStorageProfileNotClaimedOK (gated, exactly-one-recognition-line already asserted — intentionally silent, not a false OK)",
	"AzureInfo.NVMeIOTimeoutChecked": "analysis/heuristics_azure.go (gated; NVMe present but param unreadable is rare/normal)",
	"GCPInfo.MaintenanceChecked":     "analysis/heuristics_gcp_test.go (gated, same intentionally-silent pattern as Azure.DisksChecked)",
	"GCPInfo.OSLoginChecked":         "analysis/heuristics_gcp.go (gated; attribute unreadable is normal)",
	"GCPInfo.TimeSyncChecked":        "analysis/heuristics_gcp.go (gated; local config absent is normal)",
	"OCIInfo.IMDSChecked":            "analysis/heuristics_oci.go (gated; IMDS unreachable is normal off-OCI)",
	"OCIInfo.AgentChecked":           "analysis/heuristics_oci.go (gated; false on non-systemd hosts, rare)",
	"OCIInfo.TimeSyncChecked":        "analysis/heuristics_oci.go (gated; local config absent is normal)",
	"OCIInfo.VNICChecked":            "analysis/heuristics_oci.go (gated; no virtio_net readable is normal off-OCI)",

	// Misc host-level "*Checked" — audited 2026-07-08.
	"AuthInfo.Checked":                       "analysis/heuristics_security.go checkAuth (explicit INFO 'SSH auth log could not be read' — already the target pattern)",
	"AuthInfo.SSHConfigChecked":              "analysis/heuristics_security.go checkAuth (gated: 'unknown policy keeps the WARN' — fails toward warning, not OK)",
	"BINDInfo.PortsChecked":                  "analysis/heuristics (gated; ss unavailable → explicit INFO disclosure already present)",
	"BINDInfo.PortsOwnershipUnverified":      "analysis/heuristics_bind_ownership_test.go (non-root ss ownership blind spot → INFO, not a false 'not listening' WARN)",
	"DockerInfo.IPForwardChecked":            "analysis/heuristics_virt.go (gated; proc unreadable on macOS/proc-less container → unknown, not disabled)",
	"FstabInfo.Checked":                      "analysis/heuristics_fstab.go (gated, no verdict when unchecked)",
	"NetworkdConfigInfo.ConfigDirUnreadable": "analysis/heuristics_networkd_test.go TestCheckNetworkdConfigUnverifiedOnDirUnreadable + checks_never_silent_test.go (shared-glob-fix: globChecked distinguishes a permission-denied /etc/systemd/network from a genuinely empty one, which filepath.Glob's own error-swallowing otherwise makes indistinguishable — see collectors/globchecked_test.go)",
	"KernelRetentionInfo.BootUnreadable":     "analysis/heuristics_maintenance.go checkKernelRetention (Unverified INFO before the Available gate) + heuristics_maintenance_test.go TestCheckKernelRetention_UnreadableBootIsUnverified + checks_never_silent_test.go; collector sets it via globChecked on /boot/vmlinuz-* (collectors/kernel_retention_glob_test.go)",
	"MemoryInfo.MemHotplugChecked":           "analysis/heuristics (gated; hotplug sysfs genuinely absent on non-hotplug kernels — not privilege-related)",
	"MemoryInfo.EDACCountersUnreadable":      "analysis/heuristics_resources.go checkMemory (FIXED: a failed ce_count/ue_count read now emits an explicit INFO alongside whatever counters WERE read, instead of silently folding into a clean 0)",
	"HardwareMemory.EDACCountersUnreadable":  "analysis/heuristics_hardware.go (same fix as MemoryInfo.EDACCountersUnreadable — shared readEDACCounts collector)",
	"MemoryInfo.MeminfoUnreadable":           "analysis/heuristics_resources.go checkMemory (FIXED: proc meminfo unreadable/unparseable on Linux — e.g. a replay bundle missing it — now emits an explicit INFO instead of falling back to a live gopsutil read)",
	"PackagesInfo.Checked":                   "collectors/packages_linux.go markStaleMetadata feeds Status; analysis/heuristics_packages.go checkPackageUpdates already discloses query-failed/stale-metadata as INFO",
	"PackagesInfo.DBHealthChecked":           "analysis/heuristics_packages.go checkPackageDBHealth (collector invariant: DBUpdatesBlocked is never true when DBHealthChecked is false — verified 2026-07-08, no live bug; defensively gated anyway)",
	"PostBootInfo.ShutdownChecked":           "analysis/heuristics (gated; tool-absent/wtmp-inconclusive reads as unknown, not clean)",
	"PostBootInfo.OOMChecked":                "analysis/heuristics_postboot.go postBootFindings (FIXED: journalctl --grep sub-call failure now emits an explicit INFO instead of a silent 0-OOM-kills clean read)",
	"PostBootInfo.PanicChecked":              "analysis/heuristics_postboot.go postBootFindings (FIXED: same fix as OOMChecked, for the panic sub-call)",
	"OOMInfo.EventsCountUnverified":          "analysis/heuristics_system.go checkOOM (FIXED: a scanner error mid-parse now emits an explicit INFO instead of silently under-counting)",
	"VMwareInfo.SCSIDisksChecked":            "analysis/heuristics (gated; no sd* disks on an NVMe-only guest is normal)",
	"VMwareInfo.ToolsRunningVerified":        "analysis/heuristics_vmware_test.go TestCheckVMware_ToolsRunningUnverified (internal-collectors-34-03: ToolsRunning=true from a /proc/*/comm process-name match only, not confirmed via systemd → INFO, spoofable signal disclosed rather than treated as authoritative)",
	"KVMGuestInfo.NICDriversChecked":         "analysis/checks_never_silent_test.go (checkKVMGuest row) + heuristics_kvmguest_test.go TestCheckKVMGuest_NICDiskEnumerationUnchecked (internal-analysis-05-04: /sys/class/net unreadable → INFO, not folded into the same silence as a fully paravirtual guest)",
	"KVMGuestInfo.DiskBusesChecked":          "analysis/checks_never_silent_test.go (checkKVMGuest row) + heuristics_kvmguest_test.go TestCheckKVMGuest_NICDiskEnumerationUnchecked (internal-analysis-05-04: /sys/block unreadable → INFO, not folded into the same silence as a fully paravirtual guest)",
	"SteamOSRemotePlay.ARPChecked":           "internal only (json:\"-\", not part of the --json contract); analysis gates on it before firing the isolation-suspected insight",
	"SessionsInfo.Checked":                   "analysis/heuristics_system.go checkSessions (FIXED: `w` unavailable now emits an explicit INFO, not a silent skip indistinguishable from 'nobody logged in')",
	"LaunchdInfo.Checked":                    "analysis/checks_never_silent_test.go (checkLaunchd row) + heuristics_round6_test.go TestCheckLaunchd_NotChecked (FIXED: launchctl list failure now emits an explicit INFO, not a silent 'checked, zero failures')",

	// "*Measured" — cgroup read-success flags. Host /proc-derived values can't be
	// validly scored against a container's cgroup limit when the cgroup side
	// couldn't be read; the heuristic must say so, not silently pass.
	"MemoryInfo.CgroupMemMeasured":        "analysis/heuristics_resources.go checkMemory (FIXED: unmeasurable cgroup memory now emits an explicit INFO instead of silently dropping the RAM check)",
	"ContainerGuestInfo.CgroupV1Measured": "analysis/heuristics_containerguest.go checkContainerGuest (already correct: cgroup v1 throttle/OOM unmeasured → explicit INFO)",
	"ContainerGuestInfo.CgroupV2Measured": "analysis/heuristics_containerguest.go checkContainerGuest (FIXED: cgroup v2 throttle/OOM unmeasured now emits an explicit INFO, matching the pre-existing v1 guard)",
}

func TestUnverifiedSignalFieldsAllRegistered(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read internal/models: %v", err)
	}

	fset := token.NewFileSet()
	found := map[string]bool{}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, perr := parser.ParseFile(fset, name, nil, 0)
		if perr != nil {
			t.Fatalf("parse %s: %v", name, perr)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			ts, ok := n.(*ast.TypeSpec)
			if !ok {
				return true
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				return true
			}
			for _, f := range st.Fields.List {
				for _, fname := range f.Names { // skip embedded (no names)
					if unverifiedSignalRe.MatchString(fname.Name) {
						found[ts.Name.Name+"."+fname.Name] = true
					}
				}
			}
			return true
		})
	}

	var unregistered, stale []string
	for key := range found {
		if _, ok := guardedUnverifiedSignals[key]; !ok {
			unregistered = append(unregistered, key)
		}
	}
	for key := range guardedUnverifiedSignals {
		if !found[key] {
			stale = append(stale, key)
		}
	}
	sort.Strings(unregistered)
	sort.Strings(stale)

	if len(unregistered) > 0 {
		t.Errorf("%d unverified-signal field(s) are not registered in guardedUnverifiedSignals:\n  %s\n\n"+
			"Each encodes a 'could not measure' state. Register it with a note on how a green OK is "+
			"prevented when it is set — add a standalone-renderer case in cmd/falseok_verdict_test.go if "+
			"the field has a renderer that can show an all-clear, else note the heuristic that folds it to "+
			"INFO/WARN. (Completeness tripwire — see this file's doc comment.)",
			len(unregistered), strings.Join(unregistered, "\n  "))
	}
	if len(stale) > 0 {
		t.Errorf("%d registry entr(y/ies) no longer exist in internal/models (remove them):\n  %s",
			len(stale), strings.Join(stale, "\n  "))
	}
}
