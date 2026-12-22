//go:build linux

package collectors

import (
	"fmt"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/source"
)

// TestSSHDConfigWalk_FanOutBudget: a glob matching more files than the budget
// must stop the walk and flag it incomplete (#1323), never read unbounded.
func TestSSHDConfigWalk_FanOutBudget(t *testing.T) {
	const n = sshdMaxIncludeFiles + 50
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutFile("/etc/ssh/sshd_config", []byte("Include /etc/ssh/conf.d/*.conf\n"))
		files := make([]string, 0, n)
		for i := 0; i < n; i++ {
			p := fmt.Sprintf("/etc/ssh/conf.d/%04d.conf", i)
			files = append(files, p)
			b.PutFile(p, []byte("MaxAuthTries 3\n"))
		}
		b.PutGlob("/etc/ssh/conf.d/*.conf", files)
	})

	w := newSSHDConfigWalk(func(string, []string) {})
	w.file("/etc/ssh/sshd_config", 0)
	if !w.unreadable {
		t.Error("walk over the file budget must set unreadable")
	}
	if w.filesRead > sshdMaxIncludeFiles {
		t.Errorf("filesRead = %d, want <= %d", w.filesRead, sshdMaxIncludeFiles)
	}
}

// TestSSHDConfigWalk_VisitedSet: files that include each other (and themselves)
// are walked once; a benign cycle is not a budget overflow.
func TestSSHDConfigWalk_VisitedSet(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutFile("/etc/ssh/sshd_config", []byte("Include /etc/ssh/a.conf\nInclude /etc/ssh/b.conf\n"))
		b.PutFile("/etc/ssh/a.conf", []byte("Include /etc/ssh/b.conf\nInclude /etc/ssh/a.conf\n"))
		b.PutFile("/etc/ssh/b.conf", []byte("Include /etc/ssh/a.conf\n"))
		for _, p := range []string{"/etc/ssh/a.conf", "/etc/ssh/b.conf"} {
			b.PutGlob(p, []string{p})
		}
	})

	w := newSSHDConfigWalk(func(string, []string) {})
	w.file("/etc/ssh/sshd_config", 0)
	if w.filesRead != 3 {
		t.Errorf("filesRead = %d, want 3 (each file walked once)", w.filesRead)
	}
	if w.unreadable {
		t.Error("a benign Include cycle must not mark the walk unreadable")
	}
}
