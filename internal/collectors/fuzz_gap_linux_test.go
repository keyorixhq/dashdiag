//go:build linux

package collectors

import (
	"context"
	"encoding/json"
	"math"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

const gapCVE = "CVE-2024-1234"

// gapCVEStrict is an upper-case, whole-id mention (what arch-audit and the
// advisory feeds print); gapCVELoose is the same match ignoring case. A
// mention that matches the strict form must read VULNERABLE; a text with no
// loose mention must never read VULNERABLE.
var (
	gapCVEStrict = regexp.MustCompile(`(^|[^0-9A-Za-z-])CVE-2024-1234($|[^0-9])`)
	gapCVELoose  = regexp.MustCompile(`(?i)(^|[^0-9A-Z-])CVE-2024-1234($|[^0-9])`)
)

// FuzzGapCVE: the whole-id match holds in both directions. A pending-update
// record that names the CVE reads VULNERABLE, one that does not never does; a
// failed tool with no output reads UNKNOWN; dnf's banner-only output is not an
// advisory; no empty status.
func FuzzGapCVE(f *testing.F) {
	f.Add(byte(0), byte(0), "Name        : FEDORA-1\nSeverity    : Important\n  Packages\n  openssl-3.1-2.fc41.x86_64\n")
	f.Add(byte(0), byte(0), "Last metadata expiration check: 0:10:22 ago on Sun 27 Dec 2026 10:00:00 AM CET.\n")
	f.Add(byte(1), byte(0), "Name : curl-8.1.rpm\nUpdate ID : patch:PHSA-1\nDescription : Security fixes for {'CVE-2024-1234'}\n")
	f.Add(byte(1), byte(0), "Name : curl-8.1.rpm\nUpdate ID : patch:PHSA-1\nDescription : Security fixes for {'CVE-2024-12345'}\n")
	f.Add(byte(2), byte(100), "Repository | Name | Category | Severity | Interactive | Status | Summary\nUpd | SUSE-1 | security | important | --- | needed | fix\n")
	f.Add(byte(2), byte(0), "Repository | Name | Category | Severity | Interactive | Status | Summary\nUpd | SUSE-1 | recommended | low | --- | needed | security no patch\n")
	f.Add(byte(3), byte(1), "curl CVE-2024-1234,CVE-2023-1 High\n")
	f.Add(byte(3), byte(1), "curl CVE-2024-12345 High\n")
	f.Add(byte(2), byte(4), "")
	f.Fuzz(func(t *testing.T, tool, exit byte, out string) {
		b := source.NewBundle()
		code := int(exit)
		var fn func(context.Context, string) *models.CVEResult
		must, may := false, false // must: VULNERABLE is required; !may: VULNERABLE is forbidden
		bannerOnly := false
		switch tool % 4 {
		case 0:
			fn = checkCVEDNF
			b.PutCmd("dnf", []string{dnfCacheOnly, "advisory", "info", "--cve", gapCVE, flagQuiet}, out, code)
			b.PutCmd("dnf", []string{dnfCacheOnly, cmdUpdateinfo, "info", "--cve", gapCVE, flagQuiet}, out, code)
			bannerOnly = code == 0 && gapOnlyBanner(out)
		case 1:
			fn = checkCVETDNF
			b.PutCmd("tdnf", []string{tdnfCacheOnly, cmdUpdateinfo, "info", flagSecurity}, out, code)
			for _, l := range strings.Split(out, "\n") {
				l = strings.TrimSpace(l)
				if strings.HasPrefix(l, "Description :") {
					must = must || (code == 0 && gapCVEStrict.MatchString(l))
					may = may || gapCVELoose.MatchString(l)
				}
			}
		case 2:
			fn = checkCVEZypper
			b.PutCmd("zypper", []string{zypperNoRefresh, "--non-interactive", "--no-color", "lp", "--cve=" + gapCVE}, out, code)
			for _, l := range strings.Split(strings.ToLower(out), "\n") {
				p := strings.Split(l, "|")
				row := len(p) >= 6 && strings.TrimSpace(p[2]) == "security" && strings.TrimSpace(p[5]) == "needed"
				must, may = must || row, may || row
			}
		case 3:
			fn = checkCVEPacman
			b.PutCached("lookpath/"+cmdArchAudit, []byte("/usr/bin/arch-audit"))
			b.PutCmd(cmdArchAudit, []string{"--format", "%n %c %s"}, out, code)
			for _, l := range strings.Split(out, "\n") {
				must = must || gapCVEStrict.MatchString(l)
				may = may || gapCVELoose.MatchString(l)
			}
		}
		withBundle(t, b, func() {
			r := fn(context.Background(), gapCVE)
			if r == nil || r.Status == "" {
				t.Fatalf("tool %d: nil or empty status for %q", tool%4, out)
			}
			if must && r.Status != models.CVEVulnerable {
				t.Fatalf("tool %d exit %d: record names the CVE but status is %v (%s) for %q", tool%4, code, r.Status, r.StatusReason, out)
			}
			if tool%4 != 0 && !may && r.Status == models.CVEVulnerable {
				t.Fatalf("tool %d exit %d: no record names the CVE but status is VULNERABLE (%s) for %q", tool%4, code, r.StatusReason, out)
			}
			if bannerOnly && r.Status != models.CVENotAffected {
				t.Fatalf("dnf banner-only output read %v (%s), want NOT_AFFECTED, out %q", r.Status, r.StatusReason, out)
			}
			if code != 0 && strings.TrimSpace(out) == "" && r.Status != models.CVEUnknown {
				t.Fatalf("tool %d exit %d with blank output: %v, want UNKNOWN, out %q", tool%4, code, r.Status, out)
			}
		})
	})
}

// gapOnlyBanner reports whether out is nothing but blank lines and dnf's
// "Last metadata expiration check" status line (at least one of them).
func gapOnlyBanner(out string) bool {
	seen := false
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l == "":
		case strings.HasPrefix(strings.ToLower(l), "last metadata expiration check"):
			seen = true
		default:
			return false
		}
	}
	return seen
}

// FuzzGapFirewall: prepending one independent table/chain with one rule adds
// exactly one rule and one chain, changes nothing else and makes it Active.
func FuzzGapFirewall(f *testing.F) {
	f.Add(true, "table inet f {\n\tset s {\n\t\ttype ipv4_addr\n\t}\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\ttcp dport 22 accept\n\t}\n}\n")
	f.Add(false, "Chain INPUT (policy DROP)\ntarget     prot opt source   destination\nACCEPT     all  --  0.0.0.0/0  0.0.0.0/0\n\nChain FORWARD (policy ACCEPT)\ntarget     prot opt source   destination\n")
	f.Fuzz(func(t *testing.T, nft bool, out string) {
		parse, pre := parseIPTList, "Chain ZZ (1 references)\nACCEPT all\n"
		if nft {
			parse, pre = parseNFTRuleset, "table inet zz {\n\tchain zz {\n\t\ttcp dport 1 accept\n\t}\n}\n"
		} else if !strings.HasPrefix(strings.TrimSpace(out), "Chain ") {
			out = "Chain A (policy ACCEPT)\n" + out
		}
		a, b := &models.FirewallInfo{}, &models.FirewallInfo{}
		parse(out, a)
		parse(pre+out, b)
		if !b.Active || b.TotalRules != a.TotalRules+1 || b.DefaultDrop != a.DefaultDrop || len(b.Chains) != len(a.Chains)+1 {
			t.Fatalf("nft=%v before %+v\nafter %+v\nfor %q", nft, a, b, out)
		}
		if a.Active != (a.TotalRules > 0) {
			t.Fatalf("Active=%v with %d rules", a.Active, a.TotalRules)
		}
	})
}

// FuzzGapSudoers: an extra NOPASSWD line is always listed and leaves the rest
// unchanged; comment and blank lines never matter.
func FuzzGapSudoers(f *testing.F) {
	f.Add("Defaults use_pty\nDefaults timestamp_timeout=5\nbob ALL=(ALL) NOPASSWD: ALL\n%admin ALL=(ALL) ALL\n")
	f.Add("Defaults logfile=\"/var/log/sudo.log\"\nALL ALL=(ALL) NOPASSWD: ALL\n#includedir /etc/sudoers.d\n")
	f.Fuzz(func(t *testing.T, body string) {
		a := parseSudoersBody(t, body)
		b := parseSudoersBody(t, "zz ALL=(ALL) NOPASSWD: ALL\n# note\n\n"+body)
		if len(b.SudoNopasswd) != len(a.SudoNopasswd)+1 || b.SudoNopasswd[0] != "zz" {
			t.Fatalf("list %q -> %q for %q", a.SudoNopasswd, b.SudoNopasswd, body)
		}
		b.SudoNopasswd = a.SudoNopasswd
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("other fields changed: %+v vs %+v", a, b)
		}
		if a.SudoTimestampMins < 0 {
			t.Fatalf("negative timeout %d", a.SudoTimestampMins)
		}
		// A NOPASSWD tag in front of a command is never lost, whatever option
		// words, host-spec layout or runas group surround it; the fuzz input picks
		// the shape and may add one more option word of its own.
		shapes := []string{
			"TYPE=sysadm_t ROLE=sysadm_r NOPASSWD: ALL",
			"CWD=\"/a b\" TIMEOUT=5m NOPASSWD: /bin/ls",
			"SETENV: NOPASSWD: ALL",
			"NOPASSWD:SETENV: ALL",
			"NOPASSWD: /bin/ls, ALL",
		}
		word := make([]byte, 0, 8)
		for i := 0; i < len(body) && len(word) < 8; i++ {
			if c := body[i]; c >= 'A' && c <= 'Z' {
				word = append(word, c)
			}
		}
		if len(word) > 0 {
			shapes = append(shapes, string(word)+"=x NOPASSWD: ALL")
		}
		for _, shape := range shapes {
			for _, line := range []string{
				"zz ALL=(ALL) " + shape,
				"zz h1=/bin/a:h2=" + shape,
				"zz h1 = /bin/a : h2 = " + shape,
			} {
				if got := parseSudoersBody(t, line+"\n").SudoNopasswd; len(got) != 1 || got[0] != "zz" {
					t.Fatalf("tag lost: %q -> %q", line, got)
				}
			}
		}
	})
}

// FuzzGapLineTables: line-based parsers must treat two inputs joined by a
// newline as the sum of both.
func FuzzGapLineTables(f *testing.F) {
	f.Add("eth0.5 | 5 | eth0", "UUID=ab / ext4 defaults 0 1\nPARTUUID=cd /boot ext4 rw 0 2")
	f.Add("-w /etc/passwd -p wa", "type=AVC msg=audit(1): comm=\"httpd\"")
	f.Fuzz(func(t *testing.T, a, b string) {
		j := a + "\n" + b
		if x, y := parseVLANConfig(j), append(parseVLANConfig(a), parseVLANConfig(b)...); len(x) != len(y) {
			t.Fatalf("vlan %+v vs %+v", x, y)
		}
		if x, y := parseAuditctlRules(j), parseAuditctlRules(a)+parseAuditctlRules(b); x != y {
			t.Fatalf("auditctl %d vs %d", x, y)
		}
		if x, y := parseAuditEventCount(j), parseAuditEventCount(a)+parseAuditEventCount(b); x != y {
			t.Fatalf("events %d vs %d", x, y)
		}
		u := map[string]bool{"known": true}
		if x, y := parseFstabDrifts(j, u, u), append(parseFstabDrifts(a, u, u), parseFstabDrifts(b, u, u)...); len(x) != len(y) {
			t.Fatalf("fstab %+v vs %+v", x, y)
		}
		_ = parseIBState(a)
		_ = ExtractAVCProcesses([]string{a, b})
		_ = extractBracketProc(a)
		_ = parseCgroupPath(a)
	})
}

// FuzzGapStorage: bounded, repeatable, JSON-encodable results.
func FuzzGapStorage(f *testing.F) {
	f.Add(byte(0), "tcp: [1] 10.0.0.1:3260,1 iqn.2001-04.com.example:storage (non-flash)\n")
	f.Add(byte(1), "mpatha (3600508b4) dm-0 HP,HSV210\nsize=100G features='0' hwhandler='0' wp=rw\n|-+- policy='round-robin 0' prio=50 status=active\n| `- 1:0:0:1 sda 8:0 active ready running\n")
	f.Add(byte(2), " 0: cs:Connected ro:Primary/Secondary ds:UpToDate/UpToDate C r-----")
	f.Add(byte(3), "Bonding Mode: IEEE 802.3ad\nMII Status: up\nSlave Interface: eth0\nMII Status: down\nSpeed: 1000 Mbps\nLink Failure Count: 3\n")
	f.Add(byte(4), "CPU Temp         | 45 degrees C      | ok\nFan1 | no reading | ns\n")
	f.Add(byte(5), "  pool: tank\n state: DEGRADED\n  scan: scrub repaired 0B\nconfig:\n\tNAME STATE READ WRITE CKSUM\n\ttank DEGRADED 0 0 0\nerrors: No known data errors\n")
	f.Add(byte(6), "1234, python, 2048\n")
	f.Add(byte(7), "phy#0\n\tInterface wlan0\n\t\tssid x\n\t\ttype managed\n\t\tchannel 36 (5180 MHz)\n")
	f.Fuzz(func(t *testing.T, sel byte, s string) {
		run := func() any {
			switch sel % 8 {
			case 0:
				return parseISCSISessions(s)
			case 1:
				return parseMultipathL(s)
			case 2:
				return parseDRBDResourceLine(s)
			case 3:
				r, _ := parseBondFileContent("bond0", s)
				return r
			case 4:
				return parseIPMISDR(s)
			case 5:
				m := map[string]models.ZFSPool{"tank": {Name: "tank"}}
				mergeZpoolStatus(s, m)
				return m
			case 6:
				return parseGPUProcesses(s)
			}
			return len(parseIwDev(s))
		}
		a, b := run(), run()
		ja, err := json.Marshal(a)
		if err != nil {
			t.Fatalf("parser %d: not JSON-encodable: %v", sel%8, err)
		}
		if jb, _ := json.Marshal(b); string(ja) != string(jb) {
			t.Fatalf("parser %d not repeatable: %s vs %s", sel%8, ja, jb)
		}
		if v := reflect.ValueOf(a); v.Kind() == reflect.Slice && v.Len() > strings.Count(s, "\n")+1 {
			t.Fatalf("parser %d: %d results from %d lines", sel%8, v.Len(), strings.Count(s, "\n")+1)
		}
	})
}

// FuzzGapNumbers: measured numbers are finite and in range.
func FuzzGapNumbers(f *testing.F) {
	f.Add("CPU BOGOMIPS:      55200.00\nFSYNCS/SECOND:     469.31\nDNS EXT:           22 ms\n")
	f.Add("4 packets transmitted, 4 received, 0% packet loss, time 3004ms\nrtt min/avg/max/mdev = 0.031/0.042/0.051/0.007 ms\n")
	f.Fuzz(func(t *testing.T, s string) {
		b := source.NewBundle()
		b.PutStat("/usr/bin/pveperf", source.FileMeta{Size: 1})
		b.PutCmd("pveperf", []string{"/var/lib/vz"}, s, 0)
		withBundle(t, b, func() {
			if _, err := json.Marshal(collectPVEPerf(context.Background(), "/var/lib/vz")); err != nil {
				t.Fatalf("pveperf: %v", err)
			}
		})
		ms, loss, ok := parseSysPingOutput(s)
		if ok && (math.IsNaN(ms) || math.IsInf(ms, 0) || ms < 0 || math.IsNaN(loss) || loss < 0 || loss > 100) {
			t.Fatalf("ping: ms=%v loss=%v for %q", ms, loss, s)
		}
	})
}

// FuzzGapFiles: file parsers that can follow includes end quickly.
func FuzzGapFiles(f *testing.F) {
	f.Add("*/5 * * * * root /usr/bin/x\n@daily root /y\n", "zone \"a.com\" { type master; file \"db.a\"; };\ninclude \"/etc/bind/b.conf\";\n", "include \"/etc/bind/a.conf\";\n")
	f.Fuzz(func(t *testing.T, cron, za, zb string) {
		b := source.NewBundle()
		b.PutFile("/etc/cron.d/x", []byte(cron))
		b.PutFile("/etc/bind/a.conf", []byte(za))
		b.PutFile("/etc/bind/b.conf", []byte(zb))
		start := time.Now()
		withBundle(t, b, func() {
			_, _ = parseCrontabFileChecked("/etc/cron.d/x", "cron.d")
			n := 0
			_ = bindParseZoneFile("/etc/bind/a.conf", 0, &n)
		})
		if d := time.Since(start); d > 3*time.Second {
			t.Fatalf("took %v for %d+%d+%d bytes", d, len(cron), len(za), len(zb))
		}
	})
}
