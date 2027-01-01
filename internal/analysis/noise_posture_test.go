package analysis

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

// DD-NOISE-POSTURE-1 tests: CRIT only for what is an outage, lowered only on a
// fact dsd read.

func rootLoginInsight(t *testing.T, sec models.SecurityInfo) models.Insight {
	t.Helper()
	sec.SSHStrictModes = true
	for _, in := range checkSecurity(sec) {
		m := strings.ToLower(in.Message)
		if strings.Contains(m, "root") && strings.Contains(m, "login") && strings.Contains(m, "ssh") {
			return in
		}
	}
	t.Fatalf("no root-login insight for %+v", sec)
	return models.Insight{}
}

func TestSSHRootLoginLevels(t *testing.T) {
	keyOnly := models.SecurityInfo{SSHPermitRoot: true, SSHAuditSource: "sshd -T", SSHPermitRootMode: "yes", SSHMatchScanned: true}
	tests := []struct {
		name string
		sec  func() models.SecurityInfo
		want string
	}{
		{"key only, read and Match-scanned: WARN", func() models.SecurityInfo { return keyOnly }, "WARN"},
		{"password path open: CRIT", func() models.SecurityInfo { s := keyOnly; s.SSHPasswordAuth = true; return s }, "CRIT"},
		{"keyboard-interactive open: CRIT", func() models.SecurityInfo { s := keyOnly; s.SSHKbdInteractiveAuth = true; return s }, "CRIT"},
		{"old bundle, sshd_config not scanned: CRIT as before", func() models.SecurityInfo { s := keyOnly; s.SSHMatchScanned = false; return s }, "CRIT"},
		{"Match override: CRIT", func() models.SecurityInfo { s := keyOnly; s.SSHMatchAuthOverride = true; return s }, "CRIT"},
		{"nothing but SSHPermitRoot known: CRIT", func() models.SecurityInfo { return models.SecurityInfo{SSHPermitRoot: true} }, "CRIT"},
		{"PVE exception unchanged: INFO", func() models.SecurityInfo { s := keyOnly; s.SSHPasswordAuth = true; s.IsPVE = true; return s }, "INFO"},
		{"offensive distro exception unchanged: INFO", func() models.SecurityInfo {
			s := keyOnly
			s.SSHPasswordAuth = true
			s.IsOffensiveDistro = true
			return s
		}, "INFO"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := rootLoginInsight(t, tt.sec())
			if got.Level != tt.want {
				t.Errorf("level = %s (%q), want %s", got.Level, got.Message, tt.want)
			}
		})
	}
}

// checkClock gets the dependents from the pre-scan: each detection dsd already
// makes raises an unsynchronized clock to CRIT, and nothing else does.
func TestClockDependentsThroughApplyThresholds(t *testing.T) {
	unsynced := models.ClockInfo{Synced: false, OffsetMs: -1, Source: "adjtimex"}
	tests := []struct {
		name  string
		other any
		want  string
	}{
		{"nothing detected: WARN", nil, "WARN"},
		{"PVE cluster: CRIT", &models.PVEInfo{ClusterName: "c", Nodes: []models.PVENode{{Name: "a"}, {Name: "b"}}}, "CRIT"},
		{"standalone PVE: WARN", &models.PVEInfo{}, "WARN"},
		{"Pacemaker/Corosync: CRIT", &models.HAInfo{Available: true}, "CRIT"},
		{"Ceph configured: CRIT", &models.CephInfo{Configured: true}, "CRIT"},
		{"etcd port: CRIT", &models.SecurityInfo{ListeningPorts: []models.PortEntry{{Port: 2379}}}, "CRIT"},
		{"Kerberos KDC port: CRIT", &models.SecurityInfo{ListeningPorts: []models.PortEntry{{Port: 88}}}, "CRIT"},
		{"unrelated port: WARN", &models.SecurityInfo{ListeningPorts: []models.PortEntry{{Port: 443}}}, "WARN"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := unsynced
			results := []runner.Result{{Name: "clock", Data: &c}}
			if tt.other != nil {
				results = append(results, runner.Result{Name: "other", Data: tt.other})
			}
			var clock []models.Insight
			for _, in := range ApplyThresholds(results, defaultThresh, platform.EnvBareMetal, platform.ContainerContext{}) {
				if in.Check == "Clock" {
					clock = append(clock, in)
				}
			}
			if len(clock) != 1 || clock[0].Level != tt.want {
				t.Fatalf("clock insights = %+v, want one %s", clock, tt.want)
			}
		})
	}
}
