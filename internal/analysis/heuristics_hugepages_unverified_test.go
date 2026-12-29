package analysis

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// A THP mode the collector could not parse (StatusReason set, meminfo fine)
// must surface as an INFO note and must not hide static huge-page findings.
func TestCheckHugePages_THPUnverifiedKeepsOtherFindings(t *testing.T) {
	unverified := models.HugePagesInfo{Available: true, StatusReason: "THP mode unparseable — THP status not verified"}
	assertLevel(t, checkHugePages(unverified), "INFO")

	wasted := unverified
	wasted.Configured, wasted.Used, wasted.ReservedGB = 100, 10, 2
	got := checkHugePages(wasted)
	if !hasLevel(got, "WARN") || !hasLevel(got, "INFO") {
		t.Errorf("want both the unverified INFO and the wasted-pages WARN, got %+v", got)
	}
}
