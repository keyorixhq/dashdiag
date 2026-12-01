package analysis

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

func TestSoftenDuringRaidRebuild(t *testing.T) {
	in := []models.Insight{
		{Check: "RAID", Level: "WARN", Message: "md0 (raid1) is REBUILDING — 12.0% complete"},
		{Check: "IO", Level: "CRIT", Message: "sda await 145 ms"},
		{Check: "Systemd", Level: "CRIT", Message: "unit mdmonitor.service has failed"},
		{Check: "Systemd", Level: "CRIT", Message: "unit nginx.service has failed"},
	}
	got := softenDuringRaidRebuild(in)
	if got[1].Level != "WARN" || got[2].Level != "WARN" {
		t.Errorf("IO and mdmonitor must drop to WARN during a rebuild, got %+v", got)
	}
	if got[3].Level != "CRIT" {
		t.Errorf("unrelated Systemd CRIT must stay CRIT, got %+v", got[3])
	}
}

func TestSoftenDuringRaidRebuild_NoRebuildKeepsCRIT(t *testing.T) {
	in := []models.Insight{
		{Check: "RAID", Level: "CRIT", Message: "md0 (raid1) is DEGRADED — 1/2 drives active"},
		{Check: "IO", Level: "CRIT", Message: "sda await 145 ms"},
	}
	if got := softenDuringRaidRebuild(in); got[1].Level != "CRIT" {
		t.Errorf("without a rebuild IO CRIT must stay, got %+v", got[1])
	}
}
