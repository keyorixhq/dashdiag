package analysis

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

func TestDedupeKdumpFailure_KeepsOnlyKdumpCheck(t *testing.T) {
	in := []models.Insight{
		{Check: "Systemd", Level: "CRIT", Message: "kdump.service failed — unit is in failed state"},
		{Check: "Kdump", Level: "WARN", Message: "kdump.service is enabled but FAILED — no crash dump"},
		{Check: "Systemd", Level: "CRIT", Message: "nginx.service failed"},
	}
	got := dedupeKdumpFailure(in)
	if len(got) != 2 || got[0].Check != "Kdump" || got[1].Message != "nginx.service failed" {
		t.Errorf("got %+v, want Kdump WARN + unrelated Systemd CRIT only", got)
	}
}

func TestDedupeKdumpFailure_NoKdumpCheckKeepsSystemd(t *testing.T) {
	in := []models.Insight{{Check: "Systemd", Level: "CRIT", Message: "kdump.service failed"}}
	if got := dedupeKdumpFailure(in); len(got) != 1 {
		t.Errorf("Systemd insight must stay when Kdump check is silent, got %+v", got)
	}
}
