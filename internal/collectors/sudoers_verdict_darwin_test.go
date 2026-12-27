//go:build darwin

package collectors

import (
	"reflect"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

func parseDarwinSudoersBody(t *testing.T, body string) *models.SecurityInfo {
	t.Helper()
	b := source.NewBundle()
	b.PutFile("/etc/sudoers.d/t", []byte(body))
	info := &models.SecurityInfo{}
	prev := SetSource(source.NewReplay(b))
	defer SetSource(prev)
	parseDarwinSudoersFile("/etc/sudoers.d/t", info)
	return info
}

func TestParseDarwinSudoersFileNopasswdListing(t *testing.T) {
	cases := []struct {
		name, body string
		want       []string
	}{
		{"S5 trailing comment names NOPASSWD", "bob ALL=(ALL) ALL # was NOPASSWD: ALL\n", nil},
		{"S5 uid user is a rule", "#1000 ALL=(ALL) NOPASSWD: ALL\n", []string{"#1000"}},
		{"S6 ALL user, later ALL command", "ALL ALL=(ALL) NOPASSWD: /bin/ls, ALL\n", []string{"ALL"}},
		{"S6 ALL user, specific commands only", "ALL ALL=(root) NOPASSWD: /usr/bin/pmset\n", nil},
		{"S7 stacked tags", "ALL ALL=(ALL) NOPASSWD:SETENV: ALL\n", []string{"ALL"}},
		{"S8 continued rule", "bob ALL=(ALL) \\\n  NOPASSWD: ALL\n", []string{"bob"}},
		{"alias name containing NOPASSWD is not a user", "Cmnd_Alias NOPASSWD_CMDS = /bin/ls\n", nil},
		{"admin group", "%admin ALL=(ALL) NOPASSWD: ALL\n", []string{"%admin"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := parseDarwinSudoersBody(t, c.body).SudoNopasswd; !reflect.DeepEqual(got, c.want) {
				t.Fatalf("SudoNopasswd = %q, want %q", got, c.want)
			}
		})
	}
}

func TestParseDarwinSudoersFileOverlongLineIsUnverified(t *testing.T) {
	body := "bob ALL=(ALL) " + strings.Repeat("/bin/x, ", (4<<20)/8+1) + "ALL\n"
	if !parseDarwinSudoersBody(t, body).SudoersUnreadable {
		t.Fatal("SudoersUnreadable = false for a line the reader cannot finish")
	}
}
