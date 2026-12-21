package cmd

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
	"github.com/keyorixhq/dashdiag/internal/render"
)

// sinkHostile carries an escape sequence, a bell, a bidi override and a C1
// control — everything a terminal could act on.
const sinkHostile = "x\x1b]0;T\x07\u202e\u009by"

func assertSinkClean(t *testing.T, where, out string) {
	t.Helper()
	for _, bad := range []string{"\x1b", "\x07", "\u202e", "\u009b"} {
		if strings.Contains(out, bad) {
			t.Errorf("%s: output contains %q", where, bad)
		}
	}
}

// The k8s tables print node and pod fields that come from the cluster.
func TestK8sTables_SanitizeFields(t *testing.T) {
	nodes := []models.K8sNodeInfo{{Name: sinkHostile, Status: sinkHostile, Roles: sinkHostile, Version: sinkHostile}}
	pods := []models.K8sPodInfo{{Namespace: sinkHostile, Name: sinkHostile, Ready: sinkHostile, Status: sinkHostile, Age: sinkHostile}}

	assertSinkClean(t, "nodes", captureStdout(t, func() { printK8sNodes(nodes, output.ModePlain) }))
	assertSinkClean(t, "all pods", captureStdout(t, func() { printK8sAllPodsTable(pods, output.ModePlain) }))
	assertSinkClean(t, "pod overview", captureStdout(t, func() { printK8sPodsOverview(pods, output.ModePlain) }))
}

// Insight text printed by the database verdict can embed a collector value.
func TestDBVerdict_SanitizesInsightMessage(t *testing.T) {
	ins := []models.Insight{{Level: "WARN", Check: "db", Message: "policy " + sinkHostile}}
	out := captureStdout(t, func() { printDBVerdict(ins, output.ModePlain, render.VerdictInfo{}) })
	assertSinkClean(t, "db verdict", out)
	if !strings.Contains(out, "policy x") {
		t.Errorf("printable text lost: %q", out)
	}
}

// The DMI product name of a guest is read from the guest itself.
func TestKVMGuestReport_SanitizesProductName(t *testing.T) {
	var buf bytes.Buffer
	printKVMGuestReport(&buf, &models.KVMGuestInfo{ProductName: sinkHostile}, time.Second, output.ModePlain)
	assertSinkClean(t, "kvm-guest", buf.String())
}
