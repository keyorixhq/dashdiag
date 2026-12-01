package analysis

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

func TestCheckCronStoppedWithJobs(t *testing.T) {
	got := checkCron(models.CronInfo{DaemonActive: false, DefinedJobs: 3})
	if len(got) != 1 || got[0].Level != "WARN" || !strings.Contains(got[0].Message, "3 cron job(s)") {
		t.Fatalf("stopped daemon with jobs must WARN with the count, got %+v", got)
	}
	// Active daemon: no stopped-daemon finding even if DefinedJobs is set.
	for _, i := range checkCron(models.CronInfo{DaemonActive: true, DefinedJobs: 3}) {
		if strings.Contains(i.Message, "is stopped") {
			t.Errorf("active daemon flagged as stopped: %+v", i)
		}
	}
}
