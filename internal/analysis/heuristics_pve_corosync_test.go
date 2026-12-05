package analysis

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

func TestPVECorosyncVotesNote(t *testing.T) {
	forced := models.PVEInfo{ClusterName: "lab", ExpectedVotes: 1, ConfiguredVotes: 3, TotalVotes: 1}
	lvl, msg := PVECorosyncVotesNote(forced)
	if lvl != "WARN" || !strings.Contains(msg, "forced") || !strings.Contains(msg, "configured for 3 votes") {
		t.Errorf("forced votes = %q %q, want WARN forced", lvl, msg)
	}
	for name, p := range map[string]models.PVEInfo{
		"normal":     {ClusterName: "lab", ExpectedVotes: 3, ConfiguredVotes: 3},
		"standalone": {ExpectedVotes: 1, ConfiguredVotes: 3},
		"unread":     {ClusterName: "lab"},
	} {
		if lvl, _ := PVECorosyncVotesNote(p); lvl != "" {
			t.Errorf("%s: unexpected note %q", name, lvl)
		}
	}
}

func TestPVECorosyncTroubleNote(t *testing.T) {
	if PVECorosyncTroubleNote(models.PVEInfo{ClusterName: "lab", CorosyncLinkDowns: 1, CorosyncRetransmits: 5}) != "" {
		t.Error("a single blip must not warn")
	}
	msg := PVECorosyncTroubleNote(models.PVEInfo{ClusterName: "lab", CorosyncLinkDowns: 4, CorosyncTokenLosses: 1, CorosyncRetransmits: 30})
	for _, want := range []string{"4 link-down", "1 token loss", "30 retransmits"} {
		if !strings.Contains(msg, want) {
			t.Errorf("note %q missing %q", msg, want)
		}
	}
	if PVECorosyncTroubleNote(models.PVEInfo{CorosyncTokenLosses: 3}) != "" {
		t.Error("a standalone node has no corosync trouble to report")
	}
}

func TestPVESingleCorosyncLink(t *testing.T) {
	nodes := []models.PVENode{{Name: "a"}, {Name: "b"}}
	if !PVESingleCorosyncLink(models.PVEInfo{ClusterName: "lab", Nodes: nodes, CorosyncLinks: 1}) {
		t.Error("two nodes on one link should be flagged")
	}
	if PVESingleCorosyncLink(models.PVEInfo{ClusterName: "lab", Nodes: nodes, CorosyncLinks: 2}) {
		t.Error("two links must not be flagged")
	}
	if PVESingleCorosyncLink(models.PVEInfo{Nodes: nodes[:1], CorosyncLinks: 1}) {
		t.Error("standalone node must not be flagged")
	}
}

func TestCheckPVEClusterCorosyncInsights(t *testing.T) {
	p := models.PVEInfo{ClusterName: "lab", QuorumOK: true, HAFencingOK: true, HAVerified: true,
		Nodes:         []models.PVENode{{Name: "a", Online: true}, {Name: "b", Online: true}},
		ExpectedVotes: 1, ConfiguredVotes: 2, CorosyncLinks: 1, CorosyncLinkDowns: 3}
	ins := checkPVECluster(p)
	got := make([]string, 0, len(ins))
	for _, in := range ins {
		got = append(got, in.Message)
	}
	joined := strings.Join(got, " | ")
	for _, want := range []string{"quorum was forced", "unstable", "single link"} {
		if !strings.Contains(joined, want) {
			t.Errorf("insights %q missing %q", joined, want)
		}
	}
}

func TestCheckPVEExtrasLockAndServices(t *testing.T) {
	p := models.PVEInfo{
		StoppedServices: []string{"pveproxy", "pvestatd"},
		Guests:          []models.PVEGuest{{VMID: 300, Name: "snaptest", Type: "qemu", Lock: "backup"}, {VMID: 301, Name: "ok", Type: "lxc"}},
	}
	var joined string
	for _, in := range checkPVESnapshotsHA(p) {
		joined += in.Message + " | "
	}
	for _, want := range []string{"pveproxy (web UI and API)", "pvestatd (status and graphs)", "qemu 300 (snaptest) is locked (backup)"} {
		if !strings.Contains(joined, want) {
			t.Errorf("insights %q missing %q", joined, want)
		}
	}
	if strings.Contains(joined, "301") {
		t.Errorf("unlocked guest 301 must not be reported: %q", joined)
	}
}

func TestPVEClockSkewNote(t *testing.T) {
	in := models.PVEInfo{Nodes: []models.PVENode{{Name: "a", ClockSkewSec: 1}, {Name: "b", ClockSkewSec: -3}}}
	if lvl, _ := PVEClockSkewNote(in); lvl != "" {
		t.Errorf("small offsets must not warn, got %q", lvl)
	}
	warn := models.PVEInfo{Nodes: []models.PVENode{{Name: "a"}, {Name: "b", ClockSkewSec: 30}}}
	if lvl, msg := PVEClockSkewNote(warn); lvl != "WARN" || !strings.Contains(msg, "b +30s") {
		t.Errorf("got %q %q, want WARN with b +30s", lvl, msg)
	}
	crit := models.PVEInfo{Nodes: []models.PVENode{{Name: "b", ClockSkewSec: 30}, {Name: "c", ClockSkewSec: -420}}}
	if lvl, msg := PVEClockSkewNote(crit); lvl != "CRIT" || !strings.Contains(msg, "c -420s") {
		t.Errorf("got %q %q, want CRIT with c -420s", lvl, msg)
	}
}
