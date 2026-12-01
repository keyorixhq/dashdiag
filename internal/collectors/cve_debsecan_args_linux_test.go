//go:build linux

package collectors

import (
	"context"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

type debsecanArgsSource struct {
	source.Source
	res  source.Result
	args *[]string
}

func (s debsecanArgsSource) Run(_ context.Context, _ string, args ...string) (source.Result, error) {
	*s.args = args
	return s.res, nil
}

// TestCheckCVEDebsecanArgs pins the Debian 13 fix: debsecan has no --cve option
// (exit 2 "no such option"), so the command must be the whole-host `--format simple`
// listing, filtered to the requested CVE.
func TestCheckCVEDebsecanArgs(t *testing.T) {
	var args []string
	stdout := "CVE-2026-3184 bsdutils\nCVE-2026-3184 bsdutils\nCVE-2026-99 dbus\n"
	defer SetSource(SetSource(debsecanArgsSource{res: source.Result{Stdout: []byte(stdout)}, args: &args}))

	got := checkCVEDebsecan(context.Background(), "CVE-2026-3184", &models.CVEResult{})
	if strings.Join(args, " ") != "--format simple" {
		t.Errorf("args = %v, want [--format simple] (no --cve)", args)
	}
	if got.Status != models.CVEVulnerable || len(got.AffectedPackages) != 1 || got.AffectedPackages[0].Name != "bsdutils" {
		t.Errorf("got %q %+v, want VULNERABLE with deduped bsdutils", got.Status, got.AffectedPackages)
	}

	got = checkCVEDebsecan(context.Background(), "CVE-2020-0001", &models.CVEResult{})
	if got.Status != models.CVENotAffected {
		t.Errorf("CVE absent from a successful listing: got %q, want NOT_AFFECTED", got.Status)
	}
}

func TestCheckCVEDebsecanFailureReasonHasStderr(t *testing.T) {
	var args []string
	res := source.Result{ExitCode: 1, Stderr: []byte("\nERROR: could not download vulnerability data\n")}
	defer SetSource(SetSource(debsecanArgsSource{res: res, args: &args}))
	got := checkCVEDebsecan(context.Background(), "CVE-2024-1", &models.CVEResult{})
	if got.Status != models.CVEUnknown || !strings.Contains(got.StatusReason, "could not download vulnerability data") {
		t.Errorf("got %q reason %q, want UNKNOWN carrying debsecan's stderr", got.Status, got.StatusReason)
	}
}
