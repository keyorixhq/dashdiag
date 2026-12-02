package analysis

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// A full thin pool freezes writes while the filesystem on it still reports free
// virtual space, so the LVM insight must say why dsd disk can read OK.
func TestCheckLVMThinPools_ExplainsDiskReadsOK(t *testing.T) {
	t.Parallel()
	ins := checkLVMThinPools([]models.LVMThinPool{{VG: "pve", Name: "data", DataPct: 100, SizeGB: 100}})
	if len(ins) != 1 || ins[0].Level != "CRIT" {
		t.Fatalf("100%% pool should be one CRIT, got %+v", ins)
	}
	joined := strings.Join(ins[0].Hints, "\n")
	if !strings.Contains(joined, "virtual size") {
		t.Errorf("hints lack the dsd disk / df explanation: %s", joined)
	}
}
