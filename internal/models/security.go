package models

// SecurityInfo holds system security posture data.
type SecurityInfo struct {
	// SSH configuration
	SSHPermitRoot          bool     `json:"ssh_permit_root"`
	SSHPasswordAuth        bool     `json:"ssh_password_auth"`
	SSHRootLogin           bool     `json:"ssh_root_login"`
	SSHPort                int      `json:"ssh_port,omitempty"`                   // non-standard port (0 = default 22)
	SSHProtocol1           bool     `json:"ssh_protocol1,omitempty"`              // Protocol 1 enabled (dangerous)
	SSHMaxAuthTries        int      `json:"ssh_max_auth_tries,omitempty"`         // 0 = not set / default
	SSHLoginGraceTime      int      `json:"ssh_login_grace_time,omitempty"`       // seconds, 0 = not set
	SSHAllowUsers          []string `json:"ssh_allow_users,omitempty"`            // narrowing: good
	SSHAllowGroups         []string `json:"ssh_allow_groups,omitempty"`           // narrowing: good
	SSHPubkeyAuth          bool     `json:"ssh_pubkey_auth"`                      // should be yes
	SSHX11Forwarding       bool     `json:"ssh_x11_forwarding,omitempty"`         // should be no on servers
	SSHAgentForwarding     bool     `json:"ssh_agent_forwarding,omitempty"`       // should be no on servers
	SSHPermitEmptyPwd      bool     `json:"ssh_permit_empty_passwords,omitempty"` // must be no
	SSHStrictModes         bool     `json:"ssh_strict_modes"`                     // should be yes (default yes)
	SSHClientAliveInterval int      `json:"ssh_client_alive_interval,omitempty"`  // idle timeout seconds
	SSHClientAliveCountMax int      `json:"ssh_client_alive_count_max,omitempty"` // max unresponsive intervals; STIG: must be 0
	// Additional CIS/STIG fields
	SSHIgnoreRhosts  bool   `json:"ssh_ignore_rhosts"`             // should be yes (default yes)
	SSHHostbasedAuth bool   `json:"ssh_hostbased_auth,omitempty"`  // should be no
	SSHPermitUserEnv bool   `json:"ssh_permit_user_env,omitempty"` // should be no
	SSHTCPForwarding bool   `json:"ssh_tcp_forwarding,omitempty"`  // should be no on servers
	SSHLogLevel      string `json:"ssh_log_level,omitempty"`       // INFO or VERBOSE
	SSHBanner        string `json:"ssh_banner,omitempty"`          // /etc/issue.net recommended
	SSHMaxSessions   int    `json:"ssh_max_sessions,omitempty"`    // CIS: <= 10
	SSHMaxStartups   string `json:"ssh_max_startups,omitempty"`    // CIS: 10:30:60
	SSHCiphers       string `json:"ssh_ciphers,omitempty"`
	SSHMACs          string `json:"ssh_macs,omitempty"`
	SSHKexAlgorithms string `json:"ssh_kex_algorithms,omitempty"`
	SSHAuditSource   string `json:"ssh_audit_source,omitempty"` // "sshd -T" or "file"
	// Inputs of the root-login verdict (models.SSHRootPasswordLogin).
	SSHPermitRootMode     string `json:"ssh_permit_root_mode,omitempty"`       // PermitRootLogin value, lowercased ("" = not read)
	SSHKbdInteractiveAuth bool   `json:"ssh_kbd_interactive_auth,omitempty"`   // KbdInteractive/ChallengeResponseAuthentication yes (PAM can prompt for a password)
	SSHAuthMethods        string `json:"ssh_authentication_methods,omitempty"` // AuthenticationMethods value ("any" or method lists)
	// SSHMatchScanned is true when sshd_config and its Includes were read
	// completely, so SSHMatchAuthOverride is a reading, not a guess. Older
	// capture bundles never recorded the file when sshd -T worked: false there.
	SSHMatchScanned bool `json:"ssh_match_scanned,omitempty"`
	// SSHMatchAuthOverride is true when a Match block sets PermitRootLogin or a
	// password-related directive: sshd -T prints the global policy only.
	SSHMatchAuthOverride bool `json:"ssh_match_auth_override,omitempty"`
	// SSHConfigUnreadable is true when an sshd_config exists but could not be read
	// (permission denied — non-root on RHEL where the file is mode 600 and
	// `sshd -T` also needs root). Without this, the SSH directives stay at their
	// secure defaults and the host reads as hardened having audited nothing.
	SSHConfigUnreadable bool `json:"ssh_config_unreadable,omitempty"`

	// Authentication
	FailedLogins   int      `json:"failed_logins"`    // failed logins in last hour
	FailedLoginIPs []string `json:"failed_login_ips"` // source IPs with most failures
	// FailedLoginsUnreadable is true when neither journald nor the auth-log
	// file could be read at all (needs root, or no auth logging configured) —
	// distinct from a genuine zero, which means the source was read and no
	// failures were found in the window.
	FailedLoginsUnreadable bool `json:"failed_logins_unreadable,omitempty"`

	// Network exposure
	ListeningPorts []PortEntry `json:"listening_ports,omitempty"`
	PortsNeedRoot  bool        `json:"ports_need_root,omitempty"` // true when process names unavailable

	// Firewall
	// CloudProvider is set on a detected cloud guest (aws/azure/gcp/scaleway/...):
	// a network firewall / security group sits in front of it, so an empty host
	// firewall or a stock auditd without rules is expected, not a misconfiguration.
	CloudProvider    string   `json:"cloud_provider,omitempty"`
	FirewallActive   bool     `json:"firewall_active"`             // any firewall running
	FirewallType     string   `json:"firewall_type,omitempty"`     // firewalld, ufw, nftables, iptables
	FirewallZone     string   `json:"firewall_zone,omitempty"`     // active zone (firewalld only)
	FirewallServices []string `json:"firewall_services,omitempty"` // allowed services
	// FirewallToolingPresent is true when a firewall backend (nftables/iptables)
	// is installed but has no active ruleset. That is the "host is unprotected"
	// misconfiguration the health Firewall check WARNs on — distinct from no
	// tooling at all. Lets `dsd security` mirror that verdict instead of reporting
	// a benign "none detected".
	FirewallToolingPresent bool `json:"firewall_tooling_present,omitempty"`
	// FirewallUnreadable is true when a firewall backend is installed but its
	// ruleset could not be read (typically a non-root run — nft/iptables need
	// CAP_NET_ADMIN). The state is unknown, so the renderer reports "not verified"
	// rather than "none detected", which would falsely imply no firewall exists.
	FirewallUnreadable bool `json:"firewall_unreadable,omitempty"`
	// FirewallConfigOnlyUnverified is true when the nft binary itself is absent
	// (so its live ruleset could never be checked) but an on-disk nftables config
	// file (/etc/nftables.conf or /etc/nftables.d/*.nft) was found. File presence
	// does not prove a ruleset is loaded — a stale config left behind after a
	// failed package removal, or an unbaked container image layer, must not read
	// as an active firewall.
	FirewallConfigOnlyUnverified bool `json:"firewall_config_only_unverified,omitempty"`
	SSHAllowed                   bool `json:"ssh_allowed"` // SSH reachable through firewall

	// Privilege escalation
	SudoNopasswd          []string `json:"sudo_nopasswd,omitempty"`           // users/groups with NOPASSWD
	SudoersUnreadable     bool     `json:"sudoers_unreadable,omitempty"`      // true when /etc/sudoers was not readable (non-root)
	SudoDefaultsPTY       bool     `json:"sudo_defaults_pty,omitempty"`       // "Defaults use_pty" present (CIS 5.3.2)
	SudoDefaultsLogfile   bool     `json:"sudo_defaults_logfile,omitempty"`   // "Defaults logfile=..." present (CIS 5.3.3)
	SudoTimestampMins     int      `json:"sudo_timestamp_mins,omitempty"`     // Defaults timestamp_timeout value in minutes (CIS 5.3.5); 0 = not set (sudo default 5min)
	SudoTimestampNever    bool     `json:"sudo_timestamp_never,omitempty"`    // true when timestamp_timeout < 0 (sessions never expire)
	SUIDBinaries          []string `json:"suid_binaries,omitempty"`           // unexpected SUID binaries
	UID0Users             []string `json:"uid0_users,omitempty"`              // non-root users with UID 0
	SuspectCrons          []string `json:"suspect_crons,omitempty"`           // cron jobs writing to sensitive paths
	EmptyPasswordAccounts []string `json:"empty_password_accounts,omitempty"` // accounts with empty password field (CRIT)
	StalePasswordAccounts []string `json:"stale_password_accounts,omitempty"` // human UIDs with no password expiry (WARN)
	// ShadowUnreadable is true when /etc/shadow exists but could not be read
	// (permission denied — a non-root run). The empty/stale-password audits then
	// read nothing, so an empty-password account would otherwise pass as a clean OK.
	ShadowUnreadable  bool     `json:"shadow_unreadable,omitempty"`
	WorldWritableDirs []string `json:"world_writable_dirs,omitempty"` // world-writable dirs missing sticky bit
	// WorldWritableFiles are world-writable regular files under system config/bin trees.
	WorldWritableFiles []string `json:"world_writable_files,omitempty"`

	// AppArmor (SLES/Ubuntu/Debian)
	AppArmorMode     string           `json:"apparmor_mode,omitempty"`     // enforce, complain, disabled
	AppArmorProfiles int              `json:"apparmor_profiles,omitempty"` // total loaded profiles (-1 = unreadable, e.g. non-root EACCES)
	AppArmorComplain int              `json:"apparmor_complain,omitempty"` // profiles in complain mode (-1 = unreadable)
	AppArmorDenials  int              `json:"apparmor_denials,omitempty"`  // denials in last hour
	AppArmorGroups   []AppArmorDenial `json:"apparmor_groups,omitempty"`   // grouped AppArmor denials
	// AppArmorDenialsUnreadable is true when the journalctl scan for AppArmor
	// denials itself failed (permission denied, journald absent, a journalctl
	// build without --grep support) — distinct from journalctl's own "exit 1,
	// zero matches" convention for --grep, which is the routine, genuinely
	// clean case. Without this, both collapsed to the same empty
	// AppArmorGroups/AppArmorDenials==0, and `dsd security` printed a
	// definitive "No denials in the last 24h" over unmeasured state.
	AppArmorDenialsUnreadable bool `json:"apparmor_denials_unreadable,omitempty"`

	// SELinux
	SELinuxDenials     int               `json:"se_linux_denials"` // denials in last hour
	SELinuxMode        string            `json:"se_linux_mode"`
	SELinuxAVCGroups   []SELinuxAVCGroup `json:"se_linux_avc_groups,omitempty"`   // grouped denials
	SELinuxBooleans    []SELinuxBoolean  `json:"se_linux_booleans,omitempty"`     // relevant off booleans
	SELinuxAutoRelabel bool              `json:"se_linux_auto_relabel,omitempty"` // /.autorelabel present
	// SELinuxUnlabeledPorts (§6-add-2): listening ports with no matching
	// `semanage port` type — SELinux will deny the service the moment it (re)binds
	// under enforcement, even though no AVC has been logged for it yet. Only
	// populated when selinuxDeepDiagnosisGate fires (enforcing/permissive + at
	// least one AVC denial already present in the window).
	SELinuxUnlabeledPorts []SELinuxUnlabeledPort `json:"se_linux_unlabeled_ports,omitempty"`
	// SELinuxContextIssues (§6-add-3): denial-implicated paths whose actual
	// context differs from the policy default with no matching semanage
	// customization — set via `chcon`, so it's silently lost on the next
	// `restorecon`/full relabel. A path covered by a real semanage fcontext rule
	// is a legitimate, permanent customization and is never included here.
	SELinuxContextIssues []SELinuxContextIssue `json:"se_linux_context_issues,omitempty"`
	// PAM
	PAMLockedAccounts []string `json:"pam_locked_accounts,omitempty"` // accounts locked by pam_faillock
	// PAMModuleFailures groups pam_unix authentication failures from non-sshd
	// services (su, sudo, login, cron, ...) over a 24h window — sshd's own
	// failures are already counted by FailedLogins/FailedLoginIPs (1h window),
	// so this excludes service=="sshd" to avoid double-counting the same signal
	// under two different counters.
	PAMModuleFailures []PAMFailure `json:"pam_module_failures,omitempty"`
	// PAMFailuresUnreadable is true when neither journald nor the auth-log
	// file could be read at all — same "couldn't check" vs "checked, found
	// nothing" distinction as FailedLoginsUnreadable.
	PAMFailuresUnreadable bool `json:"pam_failures_unreadable,omitempty"`

	// RHEL/Rocky-specific security
	FIPSEnabled     bool   `json:"fips_enabled"`            // /proc/sys/crypto/fips_enabled
	CryptoPolicy    string `json:"crypto_policy,omitempty"` // DEFAULT, FIPS, FUTURE, LEGACY
	USBGuardActive  bool   `json:"usb_guard_active"`        // usbguard service running
	AIDEInstalled   bool   `json:"aide_installed"`          // aide binary present
	AIDEDBExists    bool   `json:"aide_db_exists"`          // /var/lib/aide/aide.db exists
	AIDELastRunDays int    `json:"aide_last_run_days"`      // days since last aide check (-1 = never)
	// AIDEDBUnreadable is true when the AIDE database path exists but could not
	// be stat'd (permission denied, non-root) — distinct from AIDEDBExists==false
	// genuinely meaning "never initialised". Without this, a present-but-unreadable
	// database collapses into the same "never initialised" WARN, telling the
	// operator to `aide --init` (destroying/reinitializing a database that is
	// actually fine) when the real fix is to re-run as root.
	AIDEDBUnreadable bool `json:"aide_db_unreadable,omitempty"`
	AuditRules       int  `json:"audit_rules"` // number of active auditd rules (-1 = unavailable)
	// AuditRulesUnreadable is true when auditd IS installed and running but
	// `auditctl -l` was refused (EACCES, non-root) — distinct from AuditRules==-1
	// meaning auditd genuinely isn't installed/running. Without this, CIS rule
	// 4.1.1 ("auditd installed and running") reads AuditRules==-1 as "not
	// installed" and FAILs a fully compliant host just because dsd ran non-root.
	AuditRulesUnreadable bool `json:"audit_rules_unreadable,omitempty"`

	// SUSE-specific: supportconfig diagnostic tool
	SupportconfigAvailable   bool   `json:"supportconfig_available"`         // supportutils package installed
	SupportconfigLastRunDays int    `json:"supportconfig_last_run_days"`     // days since last archive (-1 = never)
	SupportconfigArchive     string `json:"supportconfig_archive,omitempty"` // path to most recent archive
	// SupportconfigUnreadable is true when /var/log could not be listed
	// (permission denied, non-root) while searching for supportconfig archives —
	// distinct from SupportconfigLastRunDays==-1 genuinely meaning "never run".
	// Without this, a present-but-unreadable archive directory collapses into
	// the same "never run" INFO as a host that has genuinely never run it.
	SupportconfigUnreadable bool `json:"supportconfig_unreadable,omitempty"`

	// SUSEConnect subscription
	SUSEConnectRegistered  bool   `json:"suseconnect_registered,omitempty"`
	SUSEConnectExpiresDays int    `json:"suseconnect_expires_days,omitempty"` // days until expiry (-1 = unknown, 0 = expired)
	SUSEConnectStatus      string `json:"suseconnect_status,omitempty"`       // ACTIVE, EXPIRED, evaluation

	Status       string `json:"status,omitempty"`
	StatusReason string `json:"status_reason,omitempty"`
	NeedsRoot    bool   `json:"needs_root,omitempty"` // some checks require root

	// Offensive/pentest distro flag — suppresses false-positive WARNs for
	// intentionally relaxed defaults (e.g. Kali Linux root SSH, no firewall).
	IsOffensiveDistro bool `json:"is_offensive_distro,omitempty"`

	// Proxmox VE host flag — suppresses false-positive WARNs for ports and SSH
	// settings that are mandatory on PVE (web UI 8006, spiceproxy 3128,
	// rpcbind 111, and root SSH login required for cluster management).
	IsPVE bool `json:"is_pve,omitempty"`

	// macOS-specific security checks (omitempty — absent in Linux JSON output)
	FileVaultEnabled  bool `json:"filevault_enabled,omitempty"`  // disk encryption on
	SIPEnabled        bool `json:"sip_enabled,omitempty"`        // System Integrity Protection
	GatekeeperEnabled bool `json:"gatekeeper_enabled,omitempty"` // Gatekeeper app validation
	IsDarwin          bool `json:"is_darwin,omitempty"`          // set by darwin collector to gate macOS heuristics
}

// PortEntry describes a listening network port.
type PortEntry struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Process  string `json:"process"`
	Expected bool   `json:"expected"`
	// ExePath is the resolved target of /proc/<pid>/exe — unlike Process
	// (/proc/<pid>/comm, freely settable by the process itself via
	// prctl(PR_SET_NAME) or argv[0]), the exe symlink names the actual binary
	// the kernel executed and cannot be spoofed without replacing that binary
	// on disk. Empty when unreadable (permission, process exited, non-root
	// run) — a "known service" downgrade must not trust Process alone without
	// this corroboration.
	ExePath string `json:"exe_path,omitempty"`
}

// SELinuxAVCGroup is a deduplicated group of AVC denials sharing the same
// source context, target context, and class — the unit an admin acts on.
type SELinuxAVCGroup struct {
	Scontext   string   `json:"scontext"`              // source context (e.g. init_t)
	Tcontext   string   `json:"tcontext"`              // target context (e.g. container_runtime_t)
	Tclass     string   `json:"tclass"`                // object class (e.g. bpf, file, port)
	Perms      []string `json:"perms"`                 // denied permissions (e.g. prog_run, read, write)
	Count      int      `json:"count"`                 // number of denials in window
	BooleanFix string   `json:"boolean_fix,omitempty"` // getsebool name to toggle, if any
	FixCmd     string   `json:"fix_cmd,omitempty"`     // recommended fix command
	// Paths holds absolute paths seen in this group's file/dir-class denials
	// (best-effort — an AVC record's name= field isn't always absolute, so a
	// denial contributing only a relative name is not represented here). Feeds
	// the chcon-vs-semanage context check (§6-add-3).
	Paths []string `json:"paths,omitempty"`
}

// SELinuxUnlabeledPort is a listening port with no matching `semanage port`
// type — SELinux will deny it the moment the service (re)binds under
// enforcement, even before any AVC has been logged for it (§6-add-2).
type SELinuxUnlabeledPort struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Process  string `json:"process,omitempty"`
}

// SELinuxContextIssue flags a denial-implicated path whose actual SELinux
// context differs from the policy default with no matching semanage fcontext
// customization — the context was set via `chcon` and will be silently
// reverted on the next `restorecon`/full relabel (§6-add-3).
type SELinuxContextIssue struct {
	Path            string `json:"path"`
	ActualContext   string `json:"actual_context"`
	ExpectedContext string `json:"expected_context"`
}

// AppArmorDenial is a grouped AppArmor denial entry.
type AppArmorDenial struct {
	Profile   string `json:"profile"`
	Operation string `json:"operation,omitempty"` // read, write, exec, etc.
	Path      string `json:"path,omitempty"`
	Count     int    `json:"count"`
}

// PAMFailure is a grouped PAM authentication failure from a non-SSH service
// (su, sudo, login, cron, etc.) — distinct from FailedLogins, which counts
// only sshd's own failed-password/invalid-user log lines.
type PAMFailure struct {
	Service string `json:"service"`
	User    string `json:"user"`
	Count   int    `json:"count"`
}

// SELinuxBoolean holds the state of a relevant SELinux boolean.
type SELinuxBoolean struct {
	Name   string `json:"name"`
	Active bool   `json:"active"`  // current value
	SetCmd string `json:"set_cmd"` // exact setsebool command to enable
}

// SnapperInfo holds Btrfs/Snapper snapshot health for SLES/openSUSE.
type SnapperInfo struct {
	Available     bool    `json:"available"`
	ConfigCount   int     `json:"config_count"`
	SnapshotCount int     `json:"snapshot_count"`
	OldestDays    int     `json:"oldest_days"`     // age of oldest snapshot
	TotalSpaceGB  float64 `json:"total_space_gb"`  // total space used by snapshots
	LastSnapshotH int     `json:"last_snapshot_h"` // hours since last snapshot (-1 = none)
	Error         string  `json:"error,omitempty"`
}

// SUSEConnectInfo holds subscription state for enterprise Linux systems.
// Covers SUSE (SUSEConnect), RHEL/Oracle/Rocky (subscription-manager),
// and Ubuntu Pro (pro status).
type SUSEConnectInfo struct {
	Platform    string `json:"platform"` // "suse", "rhel", "ubuntu-pro"
	Registered  bool   `json:"registered"`
	ExpiresDays int    `json:"expires_days"` // -1=unknown, 0=expired, >0=days remaining
	Status      string `json:"status"`       // ACTIVE, EXPIRED, evaluation, attached, detached
	// StatusUnverified is true when `subscription-manager status` ran but its
	// output matched none of the recognized patterns (current/expired/not
	// registered) — Status then holds the raw unparsed text, which must NOT be
	// read as "current" just because it fell through to no explicit case.
	StatusUnverified bool `json:"status_unverified,omitempty"`
}
