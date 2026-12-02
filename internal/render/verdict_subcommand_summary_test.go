package render

import (
	"strings"
	"testing"
)

func TestVerdictInfo_SubcommandSummary(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		v         VerdictInfo
		wantLevel string
		wantText  string
	}{
		{"clean", VerdictInfo{Level: "OK"}, "ok", "cpu healthy. Checks passed"},
		{"floored", VerdictInfo{Level: "WARN", NotRun: 2, Unverified: 2}, "warn", "Not fully verified"},
		{"skipped only", VerdictInfo{Level: "OK", NeedsRoot: 1, Skipped: 1}, "ok", "needs root: 1 check skipped"},
		{"findings", VerdictInfo{Level: "CRIT", Crit: 1, Warn: 2}, "warn", "1 critical, 2 warning finding(s)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			level, text := tt.v.SubcommandSummary("cpu")
			if level != tt.wantLevel {
				t.Errorf("level = %q, want %q", level, tt.wantLevel)
			}
			if !strings.Contains(text, tt.wantText) {
				t.Errorf("text = %q, want it to contain %q", text, tt.wantText)
			}
			if !strings.HasPrefix(text, "cpu") {
				t.Errorf("text = %q, want it to start with the subject", text)
			}
		})
	}
}
