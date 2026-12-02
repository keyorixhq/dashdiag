package analysis

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

func TestCloudFirewallLabels_Scaleway(t *testing.T) {
	t.Parallel()
	label, term, where := cloudFirewallLabels("scaleway")
	if label != "Scaleway" || term != "Security Group" || !strings.Contains(where, "Scaleway") {
		t.Errorf("scaleway labels = %q/%q/%q", label, term, where)
	}
}

// A stock cloud image runs auditd with no rules; WARN only off-cloud.
func TestAuditdNoRules_InfoOnCloud(t *testing.T) {
	t.Parallel()
	level := func(provider string) string {
		for _, in := range checkRHELSecurityHardening(models.SecurityInfo{AuditRules: 0, SELinuxMode: "enforcing", CloudProvider: provider}) {
			if strings.Contains(in.Message, "no active rules") {
				return in.Level
			}
		}
		return ""
	}
	if got := level("scaleway"); got != "INFO" {
		t.Errorf("cloud guest auditd-no-rules level = %q, want INFO", got)
	}
	if got := level(""); got != "WARN" {
		t.Errorf("bare-metal auditd-no-rules level = %q, want WARN", got)
	}
}
