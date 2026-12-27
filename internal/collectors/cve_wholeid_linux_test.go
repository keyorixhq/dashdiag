//go:build linux

package collectors

import (
	"context"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

const wholeIDQuery = "CVE-2024-1234"

func withBundle(t *testing.T, b *source.Bundle, fn func()) {
	t.Helper()
	prev := SetSource(source.NewReplay(b))
	defer SetSource(prev)
	fn()
}

// A CVE sequence number has no fixed length: CVE-2024-1234 is a prefix of
// CVE-2024-12345. Asking for the short id on a host that only has the long one
// must not read VULNERABLE.
func TestCheckCVETDNFMatchesWholeID(t *testing.T) {
	cases := []struct {
		name string
		desc string
		want models.CVEStatus
	}{
		{"longer id only", "Security fixes for {'CVE-2024-12345'}", models.CVENotAffected},
		{"exact id", "Security fixes for {'CVE-2024-1234'}", models.CVEVulnerable},
		{"exact id in a list", "Security fixes for CVE-2023-1, cve-2024-1234, CVE-2024-99999", models.CVEVulnerable},
		{"exact id at the end of a sentence", "Security fixes for CVE-2024-1234.", models.CVEVulnerable},
		{"id glued to a longer prefix", "Security fixes for XCVE-2024-1234", models.CVENotAffected},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := source.NewBundle()
			b.PutCmd("tdnf", []string{tdnfCacheOnly, cmdUpdateinfo, "info", flagSecurity},
				"Name : curl-8.1.rpm\nUpdate ID : patch:PHSA-1\nDescription : "+c.desc+"\n", 0)
			withBundle(t, b, func() {
				if got := checkCVETDNF(context.Background(), wholeIDQuery); got.Status != c.want {
					t.Fatalf("status = %v (%s), want %v", got.Status, got.StatusReason, c.want)
				}
			})
		})
	}
}

func TestCheckCVEPacmanMatchesWholeID(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want models.CVEStatus
	}{
		{"longer id only", "curl CVE-2024-12345 High\n", models.CVENotAffected},
		{"longer id in a list", "curl CVE-2024-12345,CVE-2023-7 High\n", models.CVENotAffected},
		{"exact id", "curl CVE-2024-1234 High\n", models.CVEVulnerable},
		{"exact id in a list", "curl CVE-2024-12345,CVE-2024-1234 High\n", models.CVEVulnerable},
		{"exact id lower case", "curl cve-2024-1234 High\n", models.CVEVulnerable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := source.NewBundle()
			b.PutCached("lookpath/"+cmdArchAudit, []byte("/usr/bin/arch-audit"))
			b.PutCmd(cmdArchAudit, []string{"--format", "%n %c %s"}, c.out, 0)
			withBundle(t, b, func() {
				if got := checkCVEPacman(context.Background(), wholeIDQuery); got.Status != c.want {
					t.Fatalf("status = %v (%s), want %v", got.Status, got.StatusReason, c.want)
				}
			})
		})
	}
}

func dnfBundle(out string) *source.Bundle {
	b := source.NewBundle()
	b.PutCmd("dnf", []string{dnfCacheOnly, "advisory", "info", "--cve", wholeIDQuery, flagQuiet}, out, 0)
	return b
}

// dnf's own "no match" message is only a verdict when no advisory record is
// printed; an advisory whose description says "no match" is still an advisory.
// A banner-only output carries no advisory: the cached metadata has none for
// this CVE, the same as empty output (dnf prints "Last metadata expiration
// check" before running any command; with a hit the record follows it).
func TestCheckCVEDNFAdvisoryTextAndBanner(t *testing.T) {
	const advisory = "Name        : FEDORA-2024-aa\nTitle       : openssl\nSeverity    : Important\nType        : security\n" +
		"Description : Fix crash when no match is found.\nCollection  :\n  Packages  : openssl-3.1-2.fc41.x86_64\n"
	const banner = "Last metadata expiration check: 0:10:22 ago on Sun 27 Dec 2026 10:00:00 AM CET.\n"
	cases := []struct {
		name string
		out  string
		want models.CVEStatus
	}{
		{"advisory text says no match", advisory, models.CVEVulnerable},
		{"advisory text says no advisory", "Name : FEDORA-1\nDescription : there is no advisory text here\n" + "  openssl-3.1-2.fc41.x86_64\n", models.CVEVulnerable},
		{"banner then advisory", banner + advisory, models.CVEVulnerable},
		{"banner only", banner, models.CVENotAffected},
		{"banner and blank lines only", "\n" + banner + "\n\n", models.CVENotAffected},
		{"dnf message, no record", "No match for argument: CVE-2024-1234\n", models.CVENotAffected},
		{"dnf message after banner", banner + "No advisory found for this CVE\n", models.CVENotAffected},
		{"empty", "", models.CVENotAffected},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			withBundle(t, dnfBundle(c.out), func() {
				if got := checkCVEDNF(context.Background(), wholeIDQuery); got.Status != c.want {
					t.Fatalf("status = %v (%s), want %v", got.Status, got.StatusReason, c.want)
				}
			})
		})
	}
}

// The words "no patch" in the summary column of a patch-table row are not
// zypper's own "nothing to do" message.
func TestCheckCVEZypperRowTextIsNotAMessage(t *testing.T) {
	const head = "Repository | Name | Category | Severity | Interactive | Status | Summary\n"
	cases := []struct {
		name string
		out  string
		want models.CVEStatus
	}{
		{"needed row, summary says no patch", head + "Upd | SUSE-1 | security | important | --- | needed | Security update: crash when no patch header\n", models.CVEVulnerable},
		{"needed row, summary says nothing to do", head + "Upd | SUSE-1 | security | important | --- | needed | nothing to do with the old kernel\n", models.CVEVulnerable},
		{"needed row, summary says no updates found", head + "Upd | SUSE-1 | security | important | --- | needed | no updates found by the old scanner\n", models.CVEVulnerable},
		{"needed row and a message line", head + "Upd | SUSE-1 | security | important | --- | needed | fix\nNo patches found for another repo.\n", models.CVEVulnerable},
		{"message only", "No patches found.\n", models.CVENotAffected},
		{"no updates found message", "Loading repository data...\nNo updates found.\n", models.CVENotAffected},
		{"applied row, summary says no patch", head + "Upd | SUSE-1 | security | important | --- | applied | no patch needed again\n", models.CVEPatched},
		{"recommended needed row mentioning security", head + "Upd | SUSE-2 | recommended | moderate | --- | needed | security tooling refresh\n", models.CVEPatched},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := source.NewBundle()
			b.PutCmd("zypper", []string{zypperNoRefresh, "--non-interactive", "--no-color", "lp", "--cve=" + wholeIDQuery}, c.out, 0)
			withBundle(t, b, func() {
				if got := checkCVEZypper(context.Background(), wholeIDQuery); got.Status != c.want {
					t.Fatalf("status = %v (%s), want %v", got.Status, got.StatusReason, c.want)
				}
			})
		})
	}
}
