package cmd

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
)

// TestPrintCronDaemonStoppedWithJobs: a stopped daemon with defined crontab jobs
// is a WARN naming the job count, ahead of the anacron/systemd-timer INFO fallbacks.
func TestPrintCronDaemonStoppedWithJobs(t *testing.T) {
	out := captureStdout(t, func() {
		printCronDaemon(&models.CronInfo{DefinedJobs: 3, AnacronPresent: true, SystemdTimers: 5}, output.ModePlain)
	})
	if !strings.Contains(out, "cron daemon is stopped — 3 cron job(s) defined in crontabs will not run") {
		t.Errorf("stopped-daemon WARN missing, got:\n%s", out)
	}
	if strings.Contains(out, "anacron only") || strings.Contains(out, "systemd timer") {
		t.Errorf("defined jobs must take precedence over the INFO fallbacks, got:\n%s", out)
	}
}
