package cmd

import (
	"strings"
	"testing"
)

func TestIsNixOS(t *testing.T) {
	cases := []struct {
		distroID string
		want     bool
	}{
		{"nixos", true},
		{"NixOS", true},
		{"ubuntu", false},
		{"", false},
	}
	for _, c := range cases {
		if got := isNixOS(c.distroID); got != c.want {
			t.Errorf("isNixOS(%q) = %v, want %v", c.distroID, got, c.want)
		}
	}
}

func TestOVALHintLinesPerFamily(t *testing.T) {
	cases := []struct {
		id       string
		contains string
		excludes string
	}{
		{"sles", "ftp.suse.com", ""},
		{"opensuse-leap", "ftp.suse.com", ""},
		{"rocky", "dnf updateinfo", "suse"},
		{"almalinux", "dnf updateinfo", "suse"},
		{"rhel", "redhat.com/security/data/oval", "suse"},
		{"ubuntu", "canonical.com/oval", "suse"},
		{"debian", "debian.org/security/oval", "suse"},
		{"alpine", "No OVAL source", "suse"},
		{"", "No OVAL source", "suse"},
	}
	for _, c := range cases {
		got := strings.Join(ovalHintLines(c.id), "\n")
		if !strings.Contains(got, c.contains) {
			t.Errorf("ovalHintLines(%q) missing %q:\n%s", c.id, c.contains, got)
		}
		if c.excludes != "" && strings.Contains(strings.ToLower(got), c.excludes) {
			t.Errorf("ovalHintLines(%q) must not mention %q:\n%s", c.id, c.excludes, got)
		}
	}
}
