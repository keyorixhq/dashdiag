package cvedata

import "testing"

func TestMentionsCVEWholeID(t *testing.T) {
	cases := []struct {
		text, id string
		want     bool
	}{
		{"CVE-2024-1234", "CVE-2024-1234", true},
		{"cve-2024-1234", "CVE-2024-1234", true},
		{"Mitre CVE-2024-1234", "CVE-2024-1234", true},
		{"{'CVE-2024-1234'}", "CVE-2024-1234", true},
		{"CVE-2024-12345, CVE-2024-1234", "CVE-2024-1234", true},
		{"CVE-2024-1234.", "CVE-2024-1234", true},
		{"CVE-2024-12345", "CVE-2024-1234", false},
		{"Mitre CVE-2024-12345", "CVE-2024-1234", false},
		{"XCVE-2024-1234", "CVE-2024-1234", false},
		{"1CVE-2024-1234", "CVE-2024-1234", false},
		{"CVE-CVE-2024-1234", "CVE-2024-1234", false},
		{"", "CVE-2024-1234", false},
		{"CVE-2024-1234", "", false},
		{"CVE-2024-12345 CVE-2024-123456", "CVE-2024-1234", false},
	}
	for _, c := range cases {
		if got := MentionsCVE(c.text, c.id); got != c.want {
			t.Errorf("MentionsCVE(%q, %q) = %v, want %v", c.text, c.id, got, c.want)
		}
	}
}
