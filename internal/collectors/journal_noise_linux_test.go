//go:build linux

package collectors

import (
	"context"
	"testing"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

func TestIsBenignKernelErr_IrqbalanceAndScaleway(t *testing.T) {
	benign := []string{
		"jun 03 09:00:00 host irqbalance[812]: cannot change irq 26 affinity: operation not permitted",
		"cannot change irq 0 affinity: operation not permitted",
		"jun 03 09:00:00 host scaleway-vmagent[77]: warning: metadata fetch failed",
	}
	for _, m := range benign {
		if !isBenignKernelErr(m) {
			t.Errorf("want benign: %q", m)
		}
	}
	notBenign := []string{
		"sshd[1]: operation not permitted",
		"irqbalance[812]: segmentation fault",
		"myapp[5]: write /var/lib/x: operation not permitted",
	}
	for _, m := range notBenign {
		if isBenignKernelErr(m) {
			t.Errorf("must not be benign: %q", m)
		}
	}
}

func TestParseJournalLine_BenignNoiseDowngradedToInfo(t *testing.T) {
	cases := []struct{ name, line string }{
		{"irqbalance warn by unit", `{"__REALTIME_TIMESTAMP":"1780000000000000","PRIORITY":"4","_SYSTEMD_UNIT":"irqbalance.service","MESSAGE":"Cannot change IRQ 26 affinity: Operation not permitted"}`},
		{"irqbalance err by syslog id", `{"__REALTIME_TIMESTAMP":"1780000000000000","PRIORITY":"3","SYSLOG_IDENTIFIER":"irqbalance","MESSAGE":"Operation not permitted"}`},
		{"scaleway-vmagent unit warning", `{"__REALTIME_TIMESTAMP":"1780000000000000","PRIORITY":"4","_SYSTEMD_UNIT":"scaleway-vmagent.service","MESSAGE":"something odd happened"}`},
	}
	for _, c := range cases {
		ev := parseJournalLine(c.line)
		if ev == nil || ev.Level != "INFO" {
			t.Errorf("%s: got %+v, want INFO", c.name, ev)
		}
	}
	// A real warning from another unit keeps its level.
	ev := parseJournalLine(`{"__REALTIME_TIMESTAMP":"1780000000000000","PRIORITY":"4","_SYSTEMD_UNIT":"myapp.service","MESSAGE":"Operation not permitted"}`)
	if ev == nil || ev.Level != "WARN" {
		t.Errorf("unrelated 'operation not permitted' must stay WARN, got %+v", ev)
	}
}

func TestCollectSeveritySummary_IrqbalanceScalewayNotCounted(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("journalctl", []string{"-p", "err", "--since", "1 hours ago", "--no-pager", "-q", "--output=short-iso"}, "", 0)
		b.PutCmd("journalctl", []string{"-p", "warning", "--since", "1 hours ago", "--no-pager", "-q", "--output=short"},
			"Jun 03 09:00:00 host irqbalance[812]: Cannot change IRQ 26 affinity: Operation not permitted\n"+
				"Jun 03 09:01:00 host scaleway-vmagent[77]: unit warning\n"+
				"Jun 03 09:02:00 host myapp[100]: disk usage climbing\n", 0)
	})
	info := &models.LogsInfo{}
	collectSeveritySummary(context.Background(), info, time.Hour)
	if info.WarningCount != 1 {
		t.Errorf("WarningCount = %d, want 1 (only the myapp line)", info.WarningCount)
	}
}
