//go:build linux

package collectors

import (
	"reflect"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

func parseSudoersBody(t testing.TB, body string) *models.SecurityInfo {
	t.Helper()
	b := source.NewBundle()
	b.PutFile("/etc/sudoers.d/t", []byte(body))
	info := &models.SecurityInfo{}
	prev := SetSource(source.NewReplay(b))
	defer SetSource(prev)
	parseSudoersFile("/etc/sudoers.d/t", info)
	return info
}

func TestParseSudoersFileNopasswdListing(t *testing.T) {
	cases := []struct {
		name, body string
		want       []string
	}{
		{"S5 trailing comment names NOPASSWD", "bob ALL=(ALL) ALL # was NOPASSWD: ALL\n", nil},
		{"S5 trailing comment, tab", "bob ALL=(ALL) ALL\t# NOPASSWD\n", nil},
		{"S5 uid user is a rule, not a comment", "#1000 ALL=(ALL) NOPASSWD: ALL\n", []string{"#1000"}},
		{"S5 uid then a comment", "#1000 ALL=(ALL) NOPASSWD: ALL # ok\n", []string{"#1000"}},
		{"S5 hash in an escaped command argument", `bob ALL=(ALL) NOPASSWD: /bin/echo \#x` + "\n", []string{"bob"}},
		{"S6 ALL user, later ALL command", "ALL ALL=(ALL) NOPASSWD: /bin/ls, ALL\n", []string{"ALL"}},
		{"S6 ALL user, specific commands only", "ALL ALL=(root) NOPASSWD: /usr/sbin/mintdrivers, /usr/sbin/mintupdate\n", nil},
		{"S7 stacked tags", "ALL ALL=(ALL) NOPASSWD:SETENV: ALL\n", []string{"ALL"}},
		{"S7 stacked tags, other order", "ALL ALL=(ALL) SETENV: NOPASSWD: ALL\n", []string{"ALL"}},
		{"S7 PASSWD revokes", "ALL ALL=(ALL) NOPASSWD: /bin/ls, PASSWD: ALL\n", nil},
		{"S8 continued rule", "bob ALL=(ALL) \\\n  NOPASSWD: ALL\n", []string{"bob"}},
		{"S8 continued rule, ALL user", "ALL ALL=(ALL) \\\n  NOPASSWD: ALL\n", []string{"ALL"}},
		{"S8 comment ending in a backslash", "# note \\\nbob ALL=(ALL) NOPASSWD: ALL\n", []string{"bob"}},
		{"option words before the tags", "bob ALL=(ALL) TYPE=sysadm_t ROLE=sysadm_r NOPASSWD: ALL\n", []string{"bob"}},
		{"option words, ALL user", "ALL ALL=(ALL) TYPE=sysadm_t ROLE=sysadm_r NOPASSWD: ALL\n", []string{"ALL"}},
		{"host specs without spaces", "bob web1=/bin/a:web2=NOPASSWD: ALL\n", []string{"bob"}},
		{"unknown option word, tag not lost", "bob ALL=(ALL) NEWOPT=x NOPASSWD: ALL\n", []string{"bob"}},
		{"NOPASSWD as a command argument is no tag", "bob ALL=(ALL) /bin/echo NOPASSWD: ALL\n", nil},
		{"alias name containing NOPASSWD is not a user", "Cmnd_Alias NOPASSWD_CMDS = /bin/ls\n", nil},
		{"specific command for a user", "deploy ALL=(ALL) NOPASSWD: /usr/bin/systemctl\n", []string{"deploy"}},
		{"password required", "deploy ALL=(ALL) ALL\n", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := parseSudoersBody(t, c.body).SudoNopasswd; !reflect.DeepEqual(got, c.want) {
				t.Fatalf("SudoNopasswd = %q, want %q", got, c.want)
			}
		})
	}
}

func TestParseSudoersFileDefaultsNegationAndOrder(t *testing.T) {
	cases := []struct {
		name, body string
		pty, log   bool
	}{
		{"S4 negated use_pty", "Defaults !use_pty\n", false, false},
		{"use_pty", "Defaults use_pty\n", true, false},
		{"enabled then negated: last wins", "Defaults use_pty\nDefaults !use_pty\n", false, false},
		{"negated then enabled: last wins", "Defaults !use_pty\nDefaults use_pty\n", true, false},
		{"same line, last wins", "Defaults use_pty, !use_pty\n", false, false},
		{"scoped negation does not switch the global one off", "Defaults use_pty\nDefaults:bob !use_pty\n", true, false},
		{"scoped enable", "Defaults:bob use_pty\n", true, false},
		{"name with a longer suffix is another setting", "Defaults use_ptyx\n", false, false},
		{"commented out", "# Defaults use_pty\n", false, false},
		{"trailing comment", "Defaults !use_pty # use_pty is off\n", false, false},
		{"logfile", "Defaults logfile=\"/var/log/sudo.log\"\n", false, true},
		{"negated logfile", "Defaults !logfile\n", false, false},
		{"logfile then negated: last wins", "Defaults logfile=/var/log/sudo.log\nDefaults !logfile\n", false, false},
		{"negated then logfile: last wins", "Defaults !logfile\nDefaults logfile=/var/log/sudo.log\n", false, true},
		{"both in one list", "Defaults use_pty, logfile=/var/log/sudo.log\n", true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := parseSudoersBody(t, c.body)
			if got.SudoDefaultsPTY != c.pty || got.SudoDefaultsLogfile != c.log {
				t.Fatalf("PTY=%v logfile=%v, want %v %v", got.SudoDefaultsPTY, got.SudoDefaultsLogfile, c.pty, c.log)
			}
		})
	}
}

// A sudoers line the parser cannot read to its end must not read as "no
// NOPASSWD rules": the file is reported unverified.
func TestParseSudoersFileOverlongLineIsUnverified(t *testing.T) {
	body := "bob ALL=(ALL) " + strings.Repeat("/bin/x, ", (4<<20)/8+1) + "ALL\nroot ALL=(ALL) NOPASSWD: ALL\n"
	if got := parseSudoersBody(t, body); !got.SudoersUnreadable {
		t.Fatalf("SudoersUnreadable = false for an unreadable line; list %q", got.SudoNopasswd)
	}
}

func TestParseSudoersFileLongLineKeepsLaterRules(t *testing.T) {
	body := "bob ALL=(ALL) " + strings.Repeat("/bin/x, ", 20000) + "ALL\nroot ALL=(ALL) NOPASSWD: ALL\n"
	got := parseSudoersBody(t, body)
	if got.SudoersUnreadable || !reflect.DeepEqual(got.SudoNopasswd, []string{"root"}) {
		t.Fatalf("unreadable=%v list=%q", got.SudoersUnreadable, got.SudoNopasswd)
	}
}
