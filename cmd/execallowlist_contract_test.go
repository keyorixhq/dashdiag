package cmd_test

// execallowlist_contract_test.go is a HAND-REVIEWED data file, not generated
// from the current source tree — that distinction is the point: it is the
// independently-stated claim of what dsd is allowed to execute, so a fuzzer
// diffing live behavior against it can catch drift instead of validating
// itself. It was built from the 2026-09-19 exec-call-site audit (every
// exec.CommandContext call site in the repo, read directly) and is meant to
// be extended by a human reading a diff, not by tooling.
//
// Every entry names a resolved binary BASENAME (matched via filepath.Base on
// whatever platform.ExecHook recorded — the fully resolved path at almost
// every call site) and a toolRule: the set of argv PREFIXES considered
// read-only for that binary, plus an optional denyAnywhere list. A recorded
// command matches iff (a) its args slice has at least one of the binary's
// prefixes as a literal prefix, AND (b) none of denyAnywhere appears
// anywhere in args. There is no "binary-level only" entry — every rule must
// list at least one prefix (an empty []string{} prefix means "this exact
// call takes no arguments at all"); a rule with zero prefixes fails the
// build (checkAllowlist's own defensive check).
//
// A prefix token of "*" (wildcardToken) matches exactly one arbitrary arg at
// that position — used only for the few real call sites with dynamic content
// BEFORE the end of the matched prefix (a CVE ID between two fixed flags, a
// bare dynamic SELinux boolean name). Trailing args AFTER the end of a
// prefix are already unconstrained (argsHavePrefix only checks a prefix) —
// that's exactly why denyAnywhere exists: for tools whose real call sites
// append a variable amount of trailing content (journalctl's per-unit `-u`
// repeats, dmesg's optional trailing flags), a short/loose prefix alone
// can't rule out a mutating flag slipped in after it, but denyAnywhere does,
// independent of position.
//
// Binaries dsd can execute ONLY via internal/fleet's ssh/scp (never through
// platform.ExecHook — see internal/platform/exechook.go's doc comment) are
// deliberately absent: "ssh" and "scp". FuzzCommandAllowlist never drives the
// `dsd fleet` subcommand, so they should never appear in a trace regardless.
type toolRule struct {
	prefixes     [][]string
	denyAnywhere []string
}

var execAllowlistContract = map[string]toolRule{
	// --- systemd / service state (query only) ---
	"systemctl": {prefixes: [][]string{
		{"show"}, // baseline.DetectLastDeployTime: "show", <svc>, "--property=ActiveEnterTimestamp", "--value"
		{"is-active"},
		{"is-enabled"},
		{"is-system-running"},
		{"--user", "is-system-running"}, // services_deep_linux.go, svcUserFlag
		{"--user", "is-active"},         // services_deep_linux.go
		{"--user", "list-units"},        // services_deep_linux.go, `systemctl --user list-units --failed` (user-scope unit list)
		{"list-units"},
		{"list-timers"},
	}},
	"systemd-analyze": {prefixes: [][]string{
		{"time"},                // systemd.go collectBootTimes
		{"blame", "--no-pager"}, // systemd.go collectBootTimes, services_deep_linux.go
	}},

	// --- process / host introspection (structurally read-only binaries: no destructive verb exists for any of these) ---
	"ps":    {prefixes: [][]string{{"aux"}, {"axo", "pid,ppid,stat,comm"}, {"-axro", "pid,pmem,rss,comm"}, {"-axro", "pid,pcpu,comm"}, {"-p", wildcardToken, "-o", "comm="}, {"-axo", "pid,stat,ppid,comm"}}}, // "aux" (init/detector.go), "axo ..." (processes.go zombie/hung-parent scan), "-axro ..." (drilldown/memory.go + cpu.go macOS top-N; BSD ps has no --sort)
	"pgrep": {prefixes: [][]string{{"-x", "sshd"}, {"timed"}, {"-x", "vzdump"}}},
	"w":     {prefixes: [][]string{{"-h"}}}, // sessions.go
	"lsof": {prefixes: [][]string{
		{"-iTCP", "-sTCP:LISTEN", "-n", "-P"},           // security_darwin.go, listening TCP sockets
		{"-p", wildcardToken, "-a", "-d", "txt", "-Fn"}, // processes.go, dynamic PID
		{"-n", "-P", "-F", "pn"},                        // drilldown/fdlimits.go
	}},
	"du": {prefixes: [][]string{{"-xsh", wildcardToken}, {"-sb", wildcardToken}}}, // dynamic path arg
	"dmesg": {
		prefixes: [][]string{
			{}, // bare `dmesg`, several fallback call sites
			{"--time-format", "iso"},
			{"--since", wildcardToken}, // dynamic timestamp
		},
		// dmesg's real mutating surface is the console-log-level/clear family —
		// none of dsd's own call sites use any of these, and none legitimately
		// ever should (a read-only diagnostic has no business changing what the
		// kernel prints to console or discarding ring-buffer content).
		denyAnywhere: []string{"-c", "-C", "-n", "-D", "-E", "--clear", "--console-off", "--console-on", "--console-level", "--read-clear"},
	},
	"journalctl": {
		prefixes: [][]string{
			{"-u"},                   // per-unit log tail, many call sites (cron/k8s/steamos/drilldown/services_deep)
			{"_COMM=sshd"},           // auth_linux.go
			{"-k"},                   // kernel-ring-buffer tail (oom_linux.go, mte_linux.go)
			{"--since=1 hour ago"},   // kernel_security.go
			{"--user"},               // services_deep_linux.go, svcUserFlag
			{"-p", "err"},            // logs_linux.go collectLogsSummary error count (dynamic --since)
			{"-p", "warning"},        // logs_linux.go collectLogsSummary warning count (dynamic --since)
			{"--since=24 hours ago"}, // security_linux.go parsePAMModuleFailures
			{"-t", "kernel"},         // security_linux.go collectAppArmorDenials (AppArmor-gated)
			{"--verify"},             // logs_linux.go, services_deep_linux.go: `--verify --file=<archived journal>` integrity check, no modification
			{"--list-boots"},         // postboot_linux.go: boot enumeration
		},
		// journalctl's real mutating/destructive surface — none of dsd's call
		// sites use any of these, and a prefix as short as {"-u"} alone can't
		// rule one out being appended after it, since real call sites have
		// unbounded per-unit trailing content.
		denyAnywhere: []string{
			"--rotate", "--vacuum-time", "--vacuum-size", "--vacuum-files",
			"--flush", "--sync", "--relinquish-var", "--setup-keys",
		},
	},

	// --- package managers: query / dry-run only ---
	"dpkg":       {prefixes: [][]string{{"--audit"}, {"-s"}, {"-l"}}},
	"dpkg-query": {prefixes: [][]string{{"-W"}}},
	"rpm":        {prefixes: [][]string{{"-qa"}, {"-q"}, {"--verify"}}}, // --verify (packages_linux.go): compares installed files to the RPM DB, no write
	"dnf": {prefixes: [][]string{
		{"--version"},
		{"--cacheonly", "advisory", "list", "--security", "--quiet"},
		{"--cacheonly", "advisory", "info", "--cve", wildcardToken, "--quiet"},
		{"--cacheonly", "updateinfo", "list", "security", "--quiet"},
		{"--cacheonly", "updateinfo", "info", "--cve", wildcardToken, "--quiet"},
		{"--cacheonly", "updateinfo", "info", "--security", "--quiet"},
		{"--cacheonly", "repolist", "--enabled", "-q"},
		{"--cacheonly", "check", "--quiet"},
		// NOTE: "makecache" can never appear here, under any prefix. Issue
		// #1103: packages_linux.go's dnfWarmCache() used to call `dnf
		// makecache -q` once per process to warm dnf's local metadata cache —
		// a real disk write that could also trigger a genuine network fetch,
		// a straight violation of the read-only/no-collector-network
		// invariants this fuzzer exists to enforce. dnfWarmCache and its call
		// sites have been REMOVED ENTIRELY (not merely left off this list):
		// every dnf call above now leads with --cacheonly, which makes dnf
		// answer only from whatever is already cached, never refreshing it
		// or touching the network — so this oracle would fail closed on ANY
		// dnf invocation that doesn't lead with --cacheonly (or is the bare
		// --version detection probe), not just on a literal "makecache". See
		// docs/findings/2026-09-19-FINDING-dnf-makecache-writes-and-network.md
		// and internal/collectors/dnf_cacheonly_governance_test.go
		// (TestDNFCallSitesUseCacheOnly), which mechanically proves via AST
		// that dnfWarmCache doesn't exist and every dnf call site here is
		// --cacheonly-qualified — the durable, code-level version of this
		// list-level guarantee.
	}},
	"apt-get": {prefixes: [][]string{
		{"-s", "upgrade"}, {"--simulate", "upgrade"}, {"--simulate", "dist-upgrade"},
		{"--version"}, // packages_linux.go version probe
		// packages_linux.go pkgIntegrityAPT read-only dependency check (AC1). A bare
		// `apt-get check` is deliberately NOT allowed: it rebuilds
		// /var/cache/apt/pkgcache.bin (a write) and takes the dpkg frontend lock
		// (fails as non-root). These flags make it strictly read-only:
		// Debug::NoLocking=true → GetLock() returns a dummy fd (no lock, runs
		// unprivileged); empty Dir::Cache::pkgcache/srcpkgcache → the cache is built
		// in memory, neither .bin file is written; -s → no-act. The full argv is
		// pinned as the prefix so no extra arg can be slipped in.
		{"-s", "-o", "Debug::NoLocking=true", "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "check"},
	}},
	// F04: every zypper/tdnf read query leads with --no-refresh / -C so it answers
	// from the local cache and never refreshes metadata or reaches a repository.
	// Pinned by TestZypperCallSitesUseNoRefresh / TestTDNFCallSitesUseCacheOnly
	// (internal/collectors). A bare form without the flag is deliberately absent.
	"zypper": {prefixes: [][]string{
		{"--version"},                       // packages_linux.go version probe (never touches metadata)
		{"--no-refresh", "needs-rebooting"}, // maintenance_linux.go: reboot-required check
		{"--no-refresh", "--non-interactive", "--no-color", "list-patches", "--category", "security"}, // cve_linux.go, packages_linux.go
		{"--no-refresh", "--non-interactive", "--no-color", "lp"},                                     // cve_linux.go checkCVEZypper (trailing --cve=<id> is dynamic)
		{"--no-refresh", "--non-interactive", "--no-color", "repos"},
		{"--no-refresh", "--non-interactive", "--no-color", "locks"},
		{"--no-refresh", "--non-interactive", "--no-color", "search", "--installed-only"},
		{"--no-refresh", "--non-interactive", "verify", "--dry-run"}, // packages_linux.go pkgIntegrityZypper
	}},
	"tdnf": {prefixes: [][]string{
		{"--version"},
		{"-C", "repolist"},
		{"-C", "-j", "repolist"},
		{"-C", "updateinfo", "list", "--security"},
		{"-C", "-j", "updateinfo", "list", "--security"},
		{"-C", "updateinfo", "info", "--security"},
	}},
	"debsecan":            {prefixes: [][]string{{"--cve", wildcardToken, "--format", "detail"}, {"--format", "simple"}}},
	"arch-audit":          {prefixes: [][]string{{"--format", "%n %c %s"}, {"-u"}}},
	"systemd-detect-virt": {prefixes: [][]string{{"-v"}}}, // logs_linux.go isVMVirtType gate
	"pro": {prefixes: [][]string{
		{"status", "--format", "json"},          // suseconnect_collector.go collectUbuntuPro
		{"security-status", "--format", "json"}, // packages_linux.go checkESMUpdates
	}},
	"update-crypto-policies": {prefixes: [][]string{{"--show"}}}, // security_linux.go, Fedora crypto-policy fallback

	// --- cloud-init (read-only status query) ---
	"cloud-init": {prefixes: [][]string{
		{"status", "--format=json"}, // cloudinit_linux.go
		{"status"},                  // cloudinit_linux.go, old-cloud-init plain-text fallback
	}},

	// --- storage / RAID / filesystem (read-only query) ---
	"smartctl": {prefixes: [][]string{{"-H"}, {"-A"}, {"--scan-open", "--json=c"}, {"-a"}, {"--json=c", "-a"}}},
	"nvme":     {prefixes: [][]string{{"smart-log"}, {"get-log"}}},
	"ethtool":  {prefixes: [][]string{{"-S"}}}, // aws/oci/vmware_linux.go, per-NIC stats (read-only)
	"zpool":    {prefixes: [][]string{{"list"}, {"status"}}},
	"lvs": {prefixes: [][]string{
		{"--noheadings", "-o", "vg_name,lv_name"},
		{"--version"},
		{"--noheadings", "--nosuffix", "--units", "g", "-o", "lv_name,vg_name,lv_attr,data_percent,metadata_percent,origin,lv_size"},
		{"--noheadings", "--nosuffix", "--units", "g", "-o", "lv_name,vg_name,lv_attr,lv_size,copy_percent"},
	}},
	"vgs":        {prefixes: [][]string{{"--noheadings", "--nosuffix", "--units", "g", "-o", "vg_name,vg_size,vg_free,vg_attr"}}},
	"pvs":        {prefixes: [][]string{{"--noheadings", "-o", "vg_name,pv_attr"}}},
	"btrfs":      {prefixes: [][]string{{"filesystem", "show"}, {"device", "stats"}, {"subvolume", "get-default"}}},
	"multipath":  {prefixes: [][]string{{"-l"}}},
	"multipathd": {prefixes: [][]string{{"show", "paths"}}},
	"drbdsetup":  {prefixes: [][]string{{"status"}}},
	"ceph":       {prefixes: [][]string{{"health", "detail"}, {"osd", "stat"}, {"health", "-f", "json"}}},

	// --- firewall / network (query only) ---
	"nft":           {prefixes: [][]string{{"list", "ruleset"}}},
	"iptables":      {prefixes: [][]string{{"-L"}, {"-nvL"}, {"-t", "filter", "-nvL", "INPUT"}}},
	"iptables-save": {prefixes: [][]string{{"-t", "nat"}}},
	"firewall-cmd": {prefixes: [][]string{
		{"--state"}, {"--get-default-zone"}, {"--list-services"}, {"--list-ports"},
		{"--get-active-zones"}, {"--query-masquerade"},
	}},
	"ufw": {prefixes: [][]string{{"status"}}},
	"ss":  {prefixes: [][]string{{"-tulpn"}, {"-tlnp"}, {"-tnp", "--no-header"}}},

	// --- SSH effective config (query only) ---
	"sshd": {prefixes: [][]string{{"-T"}}}, // security_linux.go: effective sshd_config dump, root only
	"nmcli": {prefixes: [][]string{
		{"-t", "-f", "ACTIVE,SSID,SIGNAL,RATE,CHAN,BSSID", "dev", "wifi", "list"},
		{"dev", "show"},
	}},
	"networkctl": {prefixes: [][]string{{"list"}, {"--json=short", "list"}}},
	"ping":       {prefixes: [][]string{{"-c", "5", "-i", "0.2", "-W", "1"}}}, // args continue with an optional "-I <srcIP>" then "<host>", both trailing
	"route":      {prefixes: [][]string{{"-n", "get", "default"}}},
	"ip": {prefixes: [][]string{
		{"link", "show"}, {"neigh", "show"},
		{"route", "get", wildcardToken}, // network_quick.go, dynamic destination IP
		{"route", "show", "default"},    // steamos_linux.go
	}},

	// --- SELinux / AppArmor / audit (query only — remediation strings are display-only, never exec'd) ---
	"getenforce": {prefixes: [][]string{{}}},                      // always called bare
	"getsebool":  {prefixes: [][]string{{"-a"}, {wildcardToken}}}, // "-a" (list all), or a single dynamic boolean name
	"semanage":   {prefixes: [][]string{{"port", "-C", "-l"}, {"fcontext", "-C", "-l"}}},
	"auditctl":   {prefixes: [][]string{{"-l"}}},
	"ausearch":   {prefixes: [][]string{{"-ts", "1hour ago", "--raw"}, {"-m", "avc", "-ts"}}},
	"aa-status":  {prefixes: [][]string{{"--pretty-json"}, {}}},
	"faillock":   {prefixes: [][]string{{"--user", wildcardToken}}}, // security_linux.go collectPAMLockedAccounts, dynamic username (may be empty)

	// --- hypervisor / container (read-only) ---
	"virsh": {prefixes: [][]string{
		{"version"}, {"list"}, {"dumpxml"}, {"dominfo"}, {"domblkerror"},
		{"net-list"}, {"net-info"}, {"pool-list"}, {"pool-info"},
	}},
	// vmware_linux.go collectVMwareStat via vmwareStatMB/vmwareStatLimit, `stat <key>` RPC to the host (read-only)
	"vmware-toolbox-cmd": {prefixes: [][]string{
		{"stat", "balloon"},
		{"stat", "swap"},
		{"stat", "memlimit"},
		{"stat", "cpulimit"},
		{"stat", "speed"},
	}},
	// postgres_linux.go: liveness probe against the local socket dir; needs no auth, read-only.
	"pg_isready":     {prefixes: [][]string{{"-h", wildcardToken, "-q"}, {"-h", wildcardToken}}},
	"pvesh":          {prefixes: [][]string{{"get"}}},
	"pveversion":     {prefixes: [][]string{{"-v"}, {}}},
	"pveperf":        {prefixes: [][]string{{wildcardToken}}}, // single dynamic path arg
	"machinectl":     {prefixes: [][]string{{"list"}}},
	"docker":         {prefixes: [][]string{{"--version"}, {"compose", "version", "--short"}}},
	"docker-compose": {prefixes: [][]string{{"version", "--short"}}}, // docker.go detectComposeStandalone, v1 standalone binary

	// --- k8s (verb is always a hardcoded literal at the call site) ---
	"kubectl":  {prefixes: [][]string{{"get"}, {"logs"}}},
	"k3s":      {prefixes: [][]string{{"kubectl", "get"}, {"kubectl", "logs"}}},
	"k0s":      {prefixes: [][]string{{"kubectl", "get"}, {"kubectl", "logs"}}},
	"microk8s": {prefixes: [][]string{{"kubectl", "get"}, {"kubectl", "logs"}}},

	// --- containerd CLI (collectors/containerd_linux.go; the name comes from ctrBinaries) ---
	// Exactly the three calls the containerd collector makes, each read-only: `version` prints
	// client and server versions, `namespaces list -q` and `-n <ns> containers list -q` only
	// list names. The namespace is the value of -n, so the verb after it stays pinned.
	"ctr":            {prefixes: [][]string{{"version"}, {"namespaces", "list", "-q"}, {"-n", wildcardToken, "containers", "list", "-q"}}},
	"containerd-ctr": {prefixes: [][]string{{"version"}, {"namespaces", "list", "-q"}, {"-n", wildcardToken, "containers", "list", "-q"}}}, // openSUSE name of the same CLI

	// --- DB clients: single hardcoded read-only query each ---
	"mongosh":   {prefixes: [][]string{{"--quiet", "--eval", mongoEvalScriptForContract}}},
	"mongo":     {prefixes: [][]string{{"--quiet", "--eval", mongoEvalScriptForContract}}}, // legacy shell fallback, same script
	"mysql":     {prefixes: [][]string{{"-e"}}},
	"psql":      {prefixes: [][]string{{"-X", "-w", "-q", "-t", "-A", "-F", "|", "-h", wildcardToken, "-U", "postgres", "-d", "postgres", "-c"}}},
	"redis-cli": {prefixes: [][]string{{"INFO"}, {"CONFIG", "GET", "maxclients"}}},

	// --- time / clock ---
	"chronyc":     {prefixes: [][]string{{"tracking"}, {"sources"}}},
	"timedatectl": {prefixes: [][]string{{"show"}}},
	"sntp":        {prefixes: [][]string{{"-t"}}},

	// --- misc query tools (structurally read-only: no write/mutating mode exists for any of these) ---
	"ioreg":     {prefixes: [][]string{{"-rn", "AppleSmartBattery"}, {"-rn", "X86PlatformPlugin"}}},
	"dmidecode": {prefixes: [][]string{{"-t", "memory"}, {"-s", "bios-version"}}},
	"nc":        {prefixes: [][]string{{"-z"}}},                                                // port probe only
	"grep":      {prefixes: [][]string{{"-E", "Failed password|Invalid user", wildcardToken}}}, // dynamic log path
	"which":     {prefixes: [][]string{{"sshd"}, {"brew"}}},                                    // auth_linux.go presence check; packages_notlinux.go (darwin)
	"last":      {prefixes: [][]string{{"-x", "-n", "20"}}},                                    // postboot_linux.go
	"nvidia-smi": {prefixes: [][]string{
		{"--query-gpu=index,name,temperature.gpu,utilization.gpu,memory.used,memory.total,power.draw,driver_version,power.limit", "--format=csv,noheader,nounits"},
		{"--query-compute-apps=pid,used_memory,name", "--format=csv,noheader,nounits"},
		{"--query-gpu=index,ecc.mode.current,ecc.mode.pending", "--format=csv,noheader"},          // gpu_linux.go applyNvidiaECC
		{"--query-gpu=index,pci.bus_id", "--format=csv,noheader"},                                 // gpu_missing_linux.go applyNvidiaBusIDs (nvidiaSMIBusIDArgs)
		{"--query-gpu=index,power.max_limit", "--format=csv,noheader,nounits"},                    // gpu_missing_linux.go applyNvidiaPowerMax
		{"--query-compute-apps=gpu_bus_id,pid,used_memory,name", "--format=csv,noheader,nounits"}, // gpu_holders_linux.go nvidiaHolders
		{"--query-gpu=index,display_active", "--format=csv,noheader"},                             // gpu_holders_linux.go nvidiaDisplayInactive
	}},

	// --- macOS-only collectors (read-only query) ---
	"sysctl": {prefixes: [][]string{
		{"-n", "vm.loadavg"},                          // cpu.go
		{"-n", "kern.maxfiles"},                       // fdlimits.go
		{"-n", "kern.memorystatus_vm_pressure_level"}, // swap.go
	}},
	"diskutil": {prefixes: [][]string{{"list"}, {"info"}}}, // list, or "info <dev>" (dev is a diskutil-discovered name, not fuzz-controlled)
	"networksetup": {prefixes: [][]string{
		{"-getmedia"}, // "-getmedia <iface>"
		{"-listallhardwareports"},
	}},
	"socketfilterfw": {prefixes: [][]string{{"--getglobalstate"}}},         // resolved path: /usr/libexec/ApplicationFirewall/socketfilterfw (security_darwin.go); matched by basename like every other entry
	"launchctl":      {prefixes: [][]string{{"list"}}},                     // launchd_darwin.go
	"iostat":         {prefixes: [][]string{{"-d", "-c", "2", "-w", "1"}}}, // io.go, two-sample disk stats read
	"fdesetup":       {prefixes: [][]string{{"status"}}},                   // security_darwin.go, FileVault status query
	"csrutil":        {prefixes: [][]string{{"status"}}},                   // security_darwin.go, System Integrity Protection status query
	"spctl":          {prefixes: [][]string{{"--status"}}},                 // security_darwin.go, Gatekeeper status query

	// --- F13: binaries the collectors execute that no fuzz host ever traced; added
	// from the call sites by TestExecAllowlistCoversEveryStaticCallSite. Every
	// prefix below is the exact read-only shape the call site uses.
	"SUSEConnect":          {prefixes: [][]string{{"--status"}, {"--status-text"}}},  // security_linux.go, packages_linux.go, suseconnect_collector.go
	"subscription-manager": {prefixes: [][]string{{"status"}}},                       // suseconnect_collector.go (RHEL)
	"corosync-quorumtool":  {prefixes: [][]string{{"-s"}}},                           // ha_collector.go, pve_linux.go
	"crm_mon":              {prefixes: [][]string{{"--output-as=xml", "-1", "-r"}}},  // ha_collector.go
	"dig":                  {prefixes: [][]string{{"@127.0.0.1", "localhost", "A"}}}, // bind_linux.go, loopback resolver probe
	"findmnt":              {prefixes: [][]string{{"-no", "FSROOT", "/"}}},           // maintenance_linux.go
	"flatpak":              {prefixes: [][]string{{"list", "--app"}}},                // steamos_linux.go
	"fuser": {prefixes: [][]string{{"-m"}}, // disk_busy_linux.go; -k would kill the holders
		denyAnywhere: []string{"-k", "--kill", "-s", "--signal"}},
	"fwupdmgr": {prefixes: [][]string{{"--version"}, {"get-upgrades", "--json"}}}, // firmware.go
	"glxinfo":  {prefixes: [][]string{{"-B"}}},                                    // gpu_linux.go
	"ipmitool": {prefixes: [][]string{{"sdr", "list", "full"}, {"sdr"}}, // ipmi_linux.go
		denyAnywhere: []string{"fill", "dump", "set", "reset", "raw", "power", "chassis", "mc", "lan", "user"}},
	"ipvsadm":  {prefixes: [][]string{{"-ln"}}},                      // k8s.go
	"iscsiadm": {prefixes: [][]string{{"-m", "session", "-P", "1"}}}, // iscsi_linux.go
	"iw": {prefixes: [][]string{{"dev", wildcardToken, "link"}, {"dev"}}, // steamos_linux.go
		denyAnywhere: []string{"set", "connect", "disconnect", "del", "add", "scan", "ibss"}},
	"iwconfig":         {prefixes: [][]string{{wildcardToken}}},                                   // network_quick.go: one validated interface name, nothing else
	"ldconfig":         {prefixes: [][]string{{"-p"}}},                                            // packages_linux.go: print the cache
	"log":              {prefixes: [][]string{{"show"}}},                                          // auth_darwin.go
	"ls":               {prefixes: [][]string{{"/boot"}, {"-dZ", "--"}}},                          // packages_linux.go, security_linux.go
	"matchpathcon":     {prefixes: [][]string{{"-n"}}},                                            // security_linux.go
	"named-checkconf":  {prefixes: [][]string{{wildcardToken}}},                                   // bind_linux.go: validated config path
	"named-checkzone":  {prefixes: [][]string{{wildcardToken, wildcardToken}}},                    // bind_linux.go: validated zone name and file
	"netstat":          {prefixes: [][]string{{"-an", "-p", "tcp"}}},                              // drilldown/network.go
	"nginx":            {prefixes: [][]string{{"-v"}, {"-t"}}},                                    // nginx_linux.go: version, config test (no -s, no -c override)
	"powermetrics":     {prefixes: [][]string{{"--samplers", "cpu_power", "-n", "1", "-i", "1"}}}, // thermal_notlinux.go
	"readelf":          {prefixes: [][]string{{"-d", "--"}}},                                      // packages_linux.go
	"resolvectl":       {prefixes: [][]string{{"status"}, {"query"}}},                             // dns_resolver_linux.go
	"rndc":             {prefixes: [][]string{{"status"}}},                                        // bind_linux.go
	"sar":              {prefixes: [][]string{{"-q", "-s"}}},                                      // timeline_linux.go
	"snapper":          {prefixes: [][]string{{"list-configs"}, {"list"}}},                        // snapper_linux.go
	"steamos-readonly": {prefixes: [][]string{{"status"}}},                                        // steamos_linux.go: status only, never enable/disable
	"top":              {prefixes: [][]string{{"-l", "2", "-s", "1", "-n", "0"}}},                 // cpu.go (macOS)
	"uname":            {prefixes: [][]string{{"-r"}}},                                            // packages_linux.go
	"uptrack-uname":    {prefixes: [][]string{{"-r"}}},                                            // maintenance_linux.go
	"uptrack-upgrade": {prefixes: [][]string{{"-n"}}, // maintenance_linux.go: -n answers no, nothing is applied
		denyAnywhere: []string{"-y", "--yes", "--all", "--autoinstall"}},
	"zfs":  {prefixes: [][]string{{"list", "-H", "-t", "snapshot", "-o", "name"}}}, // pve_storage_state.go
	"brew": {prefixes: [][]string{{"outdated", "--quiet"}}},                        // packages_notlinux.go (macOS, network off by default)
}

// mongoEvalScriptForContract is a byte-for-byte copy of
// internal/collectors/mongodb_linux.go's unexported mongoEvalScript constant
// (cross-package, can't import it directly — this file is hand-reviewed data
// specifically so it doesn't depend on production code compiling a certain
// way). If that constant's script ever changes, this copy must be updated in
// the same change or FuzzCommandAllowlist will correctly start failing.
const mongoEvalScriptForContract = `var o={};var h=db.hello();o.v=db.version();o.set=h.setName||"";` +
	`var c=db.serverStatus().connections;o.cc=c.current;o.ca=c.available;` +
	`if(o.set){try{var s=rs.status();` +
	`o.hp=s.members.some(function(m){return m.stateStr=="PRIMARY"});` +
	`o.dm=s.members.filter(function(m){return m.health===0}).length;` +
	`o.mn=s.members.length}catch(e){o.re=String(e)}}print(JSON.stringify(o))`

// execAllowlistKnownException documents call sites that DON'T go through
// platform.ResolveTrustedTool and so are recorded with a bare/relative name
// rather than a resolved path — currently just localeSafeCmd's "ping"/"route"
// call sites (internal/collectors/network_quick.go), tracked as KV-PING-ROUTE-
// UNRESOLVED in the known-violations registry (knownviolations_test.go). The
// allowlist entries above for "ping"/"route" already cover their args either
// way; this map exists so the contract file states the gap explicitly rather
// than silently relying on the coincidence that both names also happen to be
// valid resolved-basenames.
var execAllowlistKnownException = map[string]string{
	"ping":  "KV-PING-ROUTE-UNRESOLVED",
	"route": "KV-PING-ROUTE-UNRESOLVED",
}
