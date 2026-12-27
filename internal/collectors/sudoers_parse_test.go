package collectors

import (
	"reflect"
	"strings"
	"testing"
)

func TestReadSudoersLines(t *testing.T) {
	cases := []struct {
		name, in string
		want     []string
	}{
		{"comment and blank", "# c\n\n  \nbob ALL=(ALL) ALL\n", []string{"bob ALL=(ALL) ALL"}},
		{"trailing comment", "bob ALL=(ALL) ALL # was NOPASSWD: ALL\n", []string{"bob ALL=(ALL) ALL"}},
		{"numeric uid is not a comment", "#1000 ALL=(ALL) NOPASSWD: ALL\n", []string{"#1000 ALL=(ALL) NOPASSWD: ALL"}},
		{"numeric uid in a list", "alice, #1001 ALL=(ALL) ALL\n", []string{"alice, #1001 ALL=(ALL) ALL"}},
		{"runas uid", "bob ALL=(#0) NOPASSWD: ALL\n", []string{"bob ALL=(#0) NOPASSWD: ALL"}},
		{"include directive is not a rule", "#includedir /etc/sudoers.d\n#include /etc/x\n", nil},
		{"escaped hash", `bob ALL=(ALL) /bin/echo \# NOPASSWD: x` + "\n", []string{`bob ALL=(ALL) /bin/echo \# NOPASSWD: x`}},
		{"quoted hash", `Defaults logfile="/var/log/a#b"` + "\n", []string{`Defaults logfile="/var/log/a#b"`}},
		{"continuation", "bob ALL=(ALL) \\\n  NOPASSWD: ALL\n", []string{"bob ALL=(ALL)    NOPASSWD: ALL"}},
		{"continuation twice", "bob \\\nALL=(ALL) \\\nALL\n", []string{"bob  ALL=(ALL)  ALL"}},
		{"backslash inside a comment does not continue", "# c \\\nbob ALL=(ALL) ALL\n", []string{"bob ALL=(ALL) ALL"}},
		{"backslash after a trailing comment does not continue", "bob ALL=(ALL) ALL # c \\\nroot ALL=(ALL) ALL\n", []string{"bob ALL=(ALL) ALL", "root ALL=(ALL) ALL"}},
		{"continuation at end of file", "bob ALL=(ALL) \\", []string{"bob ALL=(ALL)"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := readSudoersLines(strings.NewReader(c.in))
			if err != nil {
				t.Fatal(err)
			}
			for i := range got {
				got[i] = strings.Join(strings.Fields(got[i]), " ")
			}
			var want []string
			for _, w := range c.want {
				want = append(want, strings.Join(strings.Fields(w), " "))
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("lines = %q, want %q", got, want)
			}
		})
	}
}

func TestReadSudoersLinesTooLongIsAnError(t *testing.T) {
	long := "bob ALL=(ALL) " + strings.Repeat("/bin/x, ", sudoersMaxLine/8+1) + "ALL\n"
	if _, err := readSudoersLines(strings.NewReader(long)); err == nil {
		t.Fatal("a line over the bound must be reported, not silently truncated")
	}
}

// A line over 64 KiB (a long host or command list) is still read in full.
func TestReadSudoersLinesLongLine(t *testing.T) {
	long := "bob ALL=(ALL) " + strings.Repeat("/bin/x, ", 20000) + "ALL\n"
	got, err := readSudoersLines(strings.NewReader(long))
	if err != nil || len(got) != 1 || !strings.HasSuffix(got[0], "/bin/x, ALL") {
		t.Fatalf("long line: err=%v lines=%d", err, len(got))
	}
}

func TestParseSudoersRule(t *testing.T) {
	cases := []struct {
		line       string
		ok         bool
		user       string
		nopasswd   bool
		allCommand bool
	}{
		{"bob ALL=(ALL) NOPASSWD: ALL", true, "bob", true, true},
		{"%wheel ALL=(ALL) NOPASSWD:ALL", true, "%wheel", true, true},
		{"ALL ALL=(ALL:ALL) NOPASSWD: ALL", true, "ALL", true, true},
		{"ALL ALL=(root) NOPASSWD: /usr/sbin/mintdrivers", true, "ALL", true, false},
		// S6: a later entry of the same list inherits NOPASSWD.
		{"ALL ALL=(ALL) NOPASSWD: /bin/ls, ALL", true, "ALL", true, true},
		{"ALL ALL=(ALL) NOPASSWD: ALL, /bin/systemctl", true, "ALL", true, true},
		// S7: stacked tags.
		{"ALL ALL=(ALL) NOPASSWD:SETENV: ALL", true, "ALL", true, true},
		{"ALL ALL=(ALL) SETENV: NOPASSWD: ALL", true, "ALL", true, true},
		{"ALL ALL=(ALL) NOPASSWD: NOEXEC: ALL", true, "ALL", true, true},
		// PASSWD switches it back off for what follows.
		{"ALL ALL=(ALL) NOPASSWD: /bin/ls, PASSWD: ALL", true, "ALL", true, false},
		{"ALL ALL=(ALL) PASSWD: ALL", true, "ALL", false, false},
		{"ALL ALL=(ALL) ALL", true, "ALL", false, false},
		// a second runas group in the list keeps the tag
		{"ALL ALL=(root) NOPASSWD: /bin/ls, (ALL) ALL", true, "ALL", true, true},
		// a second host spec starts without tags
		{"bob h1=(ALL) NOPASSWD: /bin/ls : h2=(ALL) ALL", true, "bob", true, false},
		{"bob h1=(ALL) ALL : h2=(ALL) NOPASSWD: ALL", true, "bob", true, true},
		// NOPASSWD only as text of a command or a name is no tag
		{"bob ALL=(ALL) /bin/echo NOPASSWD: ALL", true, "bob", false, false},
		{"bob ALL=(ALL) /opt/NOPASSWD:x/run", true, "bob", false, false},
		{"#1000 ALL=(ALL) NOPASSWD: ALL", true, "#1000", true, true},
		{"alice, bob ALL=(ALL) NOPASSWD: ALL", true, "alice,", true, true},
		// option words stand between the runas group and the tags
		{"bob ALL=(ALL) TYPE=sysadm_t ROLE=sysadm_r NOPASSWD: ALL", true, "bob", true, true},
		{"ALL ALL=(ALL) TYPE=sysadm_t ROLE=sysadm_r NOPASSWD: ALL", true, "ALL", true, true},
		{"bob ALL=(ALL) CWD=/srv NOPASSWD: /bin/ls", true, "bob", true, false},
		{`bob ALL=(ALL) CWD="/srv/my dir" TIMEOUT=5m NOPASSWD: ALL`, true, "bob", true, true},
		{"bob ALL=(ALL) NOTBEFORE=20240101 NOTAFTER=20990101 APPARMOR_PROFILE=p PRIVS=x LIMITPRIVS=y CHROOT=/r NOPASSWD: ALL", true, "bob", true, true},
		{"bob ALL=(ALL) NOPASSWD: CWD=/srv ALL", true, "bob", true, true},
		{"bob ALL=(ALL) TYPE=sysadm_t ALL", true, "bob", false, false},
		// host specs need no spaces around the colon
		{"bob web1=/bin/a:web2=NOPASSWD: ALL", true, "bob", true, true},
		{"bob web1=NOPASSWD: /bin/a:web2=ALL", true, "bob", true, false},
		{"bob web1=/bin/a:web2=ALL", true, "bob", false, false},
		// a digest colon and an escaped colon do not start a host spec
		{"bob ALL=(ALL) NOPASSWD: sha256:Zm9vYg== /bin/ls", true, "bob", true, false},
		{`bob ALL=(ALL) NOPASSWD: /bin/a\:b=c`, true, "bob", true, false},
		// safety net: a tag the walk cannot place still lists the user
		{"bob ALL=(ALL) UNKNOWN=x NOPASSWD: ALL", true, "bob", true, false},
		{"ALL ALL=(ALL) UNKNOWN=x NOPASSWD: ALL", true, "ALL", true, true},
		{"bob h1=/bin/a:h2=NEWOPT=x NOPASSWD: ALL", true, "bob", true, false},
		{"bob ALL=(ALL) /bin/echo NOPASSWD: ALL", true, "bob", false, false},
		{`bob ALL=(ALL) /bin/echo "NOPASSWD: ALL"`, true, "bob", false, false},
		// not user specifications
		{"Defaults use_pty", false, "", false, false},
		{"Cmnd_Alias NOPASSWD_CMDS = /bin/ls", false, "", false, false},
		{"User_Alias ADMINS = alice, bob", false, "", false, false},
		{"", false, "", false, false},
	}
	for _, c := range cases {
		got, ok := parseSudoersRule(c.line)
		if ok != c.ok || got.user != c.user || got.nopasswd != c.nopasswd || got.allCmds != c.allCommand {
			t.Errorf("parseSudoersRule(%q) = %+v ok=%v, want user=%q nopasswd=%v all=%v ok=%v",
				c.line, got, ok, c.user, c.nopasswd, c.allCommand, c.ok)
		}
	}
}

func TestParseSudoersDefaults(t *testing.T) {
	got := parseSudoersDefaults(`Defaults use_pty, !requiretty, logfile="/var/log/a,b.log", timestamp_timeout=5`)
	want := []sudoersDefault{
		{name: "use_pty"},
		{name: "requiretty", negated: true},
		{name: "logfile", value: `"/var/log/a,b.log"`, hasValue: true},
		{name: "timestamp_timeout", value: "5", hasValue: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	if d := parseSudoersDefaults("Defaults:bob !use_pty"); len(d) != 1 || !d[0].scoped || !d[0].negated || d[0].name != "use_pty" {
		t.Errorf("scoped negation: %+v", d)
	}
	if d := parseSudoersDefaults("Defaults@host use_pty"); len(d) != 1 || !d[0].scoped {
		t.Errorf("host scope: %+v", d)
	}
	for _, line := range []string{"DefaultsX use_pty", "bob ALL=(ALL) ALL", "Defaults", ""} {
		if d := parseSudoersDefaults(line); d != nil {
			t.Errorf("parseSudoersDefaults(%q) = %+v, want nil", line, d)
		}
	}
}
