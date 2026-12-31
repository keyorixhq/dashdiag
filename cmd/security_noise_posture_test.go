package cmd

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
)

// DD-NOISE-POSTURE-1: the dsd security detail lines say what the verdict says.
func TestPermitRootLoginLineFollowsVerdict(t *testing.T) {
	keyOnly := &models.SecurityInfo{SSHPermitRoot: true, SSHAuditSource: "sshd -T", SSHPermitRootMode: "yes", SSHMatchScanned: true}
	out := captureStdout(t, func() { printSSHConfigSection(keyOnly, output.ModePlain) })
	if !strings.Contains(out, "root by key only") || strings.Contains(out, "INSECURE") {
		t.Errorf("key-only root login should read as key only, got:\n%s", out)
	}

	pw := *keyOnly
	pw.SSHPasswordAuth = true
	out = captureStdout(t, func() { printSSHConfigSection(&pw, output.ModePlain) })
	if !strings.Contains(out, "yes (INSECURE") {
		t.Errorf("root with a password path should read INSECURE, got:\n%s", out)
	}

	unscanned := *keyOnly
	unscanned.SSHMatchScanned = false
	out = captureStdout(t, func() { printSSHConfigSection(&unscanned, output.ModePlain) })
	if !strings.Contains(out, "INSECURE") {
		t.Errorf("an unverified key-only claim must stay INSECURE, got:\n%s", out)
	}

	prohibit := &models.SecurityInfo{SSHPermitRootMode: "prohibit-password", SSHAuditSource: "sshd -T"}
	out = captureStdout(t, func() { printSSHConfigSection(prohibit, output.ModePlain) })
	if !strings.Contains(out, "prohibit-password (root by key only)") {
		t.Errorf("prohibit-password should name the mode, got:\n%s", out)
	}
}
