package analysis

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

func failedUnits(units ...string) []models.Insight {
	out := make([]models.Insight, 0, len(units))
	for _, u := range units {
		out = append(out, failedUnitInsight(u, false, false))
	}
	return out
}

func TestGroupFailedUnits14(t *testing.T) {
	units := []string{"run-u7.service", "alpha.service", "bravo.service", "run-r3f.scope", "charlie.service",
		"delta.service", "echo.service", "foxtrot.service", "golf.service", "hotel.service",
		"india.service", "juliet.service", "kilo.service", "lima.service"}
	in := append([]models.Insight{{Level: "WARN", Check: "Memory", Message: "memory 91% used"}}, failedUnits(units...)...)
	in = append(in, models.Insight{Level: "INFO", Check: "Clock", Message: "ntp ok"})
	in[2].Details = &models.Details{Type: "log_tail", Title: "Recent journal output for alpha.service"}
	before := append([]models.Insight(nil), in...)

	got := GroupFailedUnits(in)

	if !reflect.DeepEqual(in, before) {
		t.Fatal("input slice was modified")
	}
	if len(got) != 3 || got[0].Check != "Memory" || got[2].Check != "Clock" {
		t.Fatalf("want Memory, group, Clock; got %+v", got)
	}
	g := got[1]
	want := "14 units have failed: alpha.service, bravo.service, charlie.service, delta.service, echo.service, ... (+9 more)"
	if g.Level != "CRIT" || g.Check != "Systemd" || g.Message != want {
		t.Errorf("group = %s %s %q\nwant CRIT Systemd %q", g.Level, g.Check, g.Message, want)
	}
	wantHints := []string{"to inspect: systemctl --failed", "to inspect: journalctl -u alpha.service -n 50"}
	if !reflect.DeepEqual(g.Hints, wantHints) {
		t.Errorf("hints = %q, want %q", g.Hints, wantHints)
	}
	if g.Details == nil || !strings.Contains(g.Details.Title, "alpha.service") {
		t.Errorf("group should carry the first named unit's journal, got %+v", g.Details)
	}
	if exitCodeOf(got) != exitCodeOf(in) {
		t.Errorf("worst level changed")
	}
}

func exitCodeOf(ins []models.Insight) string {
	worst := "OK"
	for _, i := range ins {
		if i.Level == "CRIT" || (i.Level == "WARN" && worst != "CRIT") {
			worst = i.Level
		}
	}
	return worst
}

// Transient systemd-run units are listed after named ones.
func TestGroupFailedUnitsTransientLast(t *testing.T) {
	got := GroupFailedUnits(failedUnits("run-u1.service", "run-r2.scope", "zeta.service"))
	if len(got) != 1 || got[0].Message != "3 units have failed: zeta.service, run-u1.service, run-r2.scope" {
		t.Fatalf("got %+v", got)
	}
}

func TestGroupFailedUnitsDoesNotFire(t *testing.T) {
	t.Run("two failed units keep their own findings", func(t *testing.T) {
		in := failedUnits("a.service", "b.service")
		if got := GroupFailedUnits(in); !reflect.DeepEqual(got, in) {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("special units are not counted toward the group", func(t *testing.T) {
		in := failedUnits("a.service", "systemd-fsck-root.service", "dbus.service")
		in = append(in, failedUnitInsight("zfs-import-cache.service", false, true)) // pools present: generic text
		in = append(in, failedUnits("b.service", "mdmonitor.service", "kdump.service")...)
		if got := GroupFailedUnits(in); !reflect.DeepEqual(got, in) {
			t.Errorf("only two plain units, nothing to group; got %+v", got)
		}
	})
	t.Run("changed or unverified insights stay", func(t *testing.T) {
		in := failedUnits("a.service", "b.service", "c.service")
		in[0].Level = "WARN"
		in[1].Unverified = true
		if got := GroupFailedUnits(in); !reflect.DeepEqual(got, in) {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("nothing", func(t *testing.T) {
		if got := GroupFailedUnits(nil); got != nil {
			t.Errorf("got %+v", got)
		}
	})
}

// A special unit among many plain ones keeps its own finding, in place.
func TestGroupFailedUnitsKeepsSpecialUnits(t *testing.T) {
	in := failedUnits("a.service", "b.service")
	in = append(in, failedUnitInsight("systemd-fsck-root.service", false, false))
	in = append(in, failedUnits("dbus.service", "c.service", "d.service")...)
	in = append(in, failedUnitInsight("zfs-import-scan.service", false, false)) // no pools: INFO
	got := GroupFailedUnits(in)
	msgs := make([]string, 0, len(got))
	for _, g := range got {
		msgs = append(msgs, g.Level+" "+g.Message)
	}
	want := []string{
		"CRIT 4 units have failed: a.service, b.service, c.service, d.service",
		"CRIT " + in[2].Message,
		"CRIT unit dbus.service has failed",
		"INFO " + in[6].Message,
	}
	if !reflect.DeepEqual(msgs, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(msgs, "\n"), strings.Join(want, "\n"))
	}
}

// Unit names are attacker-influenced: the hint example uses the first name that
// passes looksLikeSafeToken, or a placeholder.
func TestGroupFailedUnitsHintSafeToken(t *testing.T) {
	got := GroupFailedUnits(failedUnits("x;id.service", "$(id).service", "ok.service"))
	if got[0].Hints[1] != "to inspect: journalctl -u ok.service -n 50" {
		t.Errorf("hint = %q", got[0].Hints[1])
	}
	got = GroupFailedUnits(failedUnits("a;b", "c|d", "e`f`"))
	if got[0].Hints[1] != "to inspect: journalctl -u <unit> -n 50" {
		t.Errorf("hint = %q", got[0].Hints[1])
	}
	for _, h := range got[0].Hints {
		for _, bad := range []string{";", "|", "`"} {
			if strings.Contains(h, bad) {
				t.Errorf("hint %q carries %q from a unit name", h, bad)
			}
		}
	}
}

func TestGroupFailedUnitsSELinux(t *testing.T) {
	in := make([]models.Insight, 0, 3)
	for i := range 3 {
		in = append(in, failedUnitInsight(fmt.Sprintf("u%d.service", i), true, false))
	}
	got := GroupFailedUnits(in)
	if len(got) != 1 || len(got[0].Hints) != 4 || !strings.HasPrefix(got[0].Hints[2], "note: SELinux is enforcing") {
		t.Errorf("got %+v", got)
	}
}

func FuzzGroupFailedUnits(f *testing.F) {
	f.Add("a.service\nb.service\nrun-u1.service", "dbus.service")
	f.Add("x;y\n\x1b[2J\nrun-r", "")
	f.Fuzz(func(t *testing.T, plain, other string) {
		var in []models.Insight
		for u := range strings.SplitSeq(plain, "\n") {
			in = append(in, failedUnitInsight(u, false, false))
		}
		in = append(in, failedUnitInsight(other, false, false))
		got := GroupFailedUnits(in)
		if len(got) > len(in) || exitCodeOf(got) != exitCodeOf(in) {
			t.Fatalf("grew or changed severity: %d -> %d", len(in), len(got))
		}
		for _, g := range got {
			for _, h := range g.Hints {
				if strings.HasPrefix(h, "to inspect: journalctl -u ") {
					u := strings.TrimSuffix(strings.TrimPrefix(h, "to inspect: journalctl -u "), " -n 50")
					if u != "<unit>" && !looksLikeSafeToken(u) {
						t.Fatalf("unsafe unit in hint %q", h)
					}
				}
			}
		}
	})
}
