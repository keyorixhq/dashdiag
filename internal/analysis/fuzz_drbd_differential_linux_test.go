//go:build linux

package analysis

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/collectors"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/runner"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// FuzzDRBDJSONTextDifferential (DD-JSONTEXT-DIFF-2) renders ONE abstract DRBD
// resource set to both dialects dashdiag parses and compares the resulting
// VERDICT:
//
//   - DRBD 8.x text: `/proc/drbd` ("cs:… ro:… ds:…" header line, stats line,
//     "sync'ed:" progress line), parsed by parseDRBDProc (drbd_linux.go).
//   - DRBD 9.x JSON: `drbdsetup status --json all`, parsed by parseDRBD9JSON
//     (drbd_linux.go), reached only when /proc/drbd carries just the 9.x header.
//
// Both are driven through the REAL exported collectors.DRBDCollector.Collect
// (replay source, so dialect selection is the production header-version gate)
// and the REAL ApplyThresholds → checkDRBD/checkDRBDResource. Like the sibling
// FuzzPackagesCrossDistroVerdictDifferential this lives in package analysis
// because collectors cannot import analysis. There is no second parser and no
// hand-written expected verdict: the oracle is agreement between the two
// production parsers feeding the one production analyzer.
//
// ORACLE (verdict, not strings): the ordered list of insight severities for
// Check "DRBD", its length and the worst class must be equal. Insight message
// text is NOT compared (it embeds the dialect's state name, see allowlist).
//
// ALLOWED, EXPLICIT DIFFERENCES (never a silent skip; each is excluded by
// construction of the abstract model, not by skipping a failing case):
//
//  1. SplitBrain is a DRBD 8.x connection state only. DRBD 9 has no such
//     connection-state (a split-brained resource is StandAlone), so the abstract
//     set omits it; the text-only CRIT is owned by TestCheckDRBD* in the analysis
//     tests.
//  2. The "waiting for peer" state is WFConnection in 8.x and Connecting in 9.x;
//     the model has one abstract state and each renderer emits its dialect name.
//     checkDRBDResource maps both to the same WARN (heuristics_storage.go:975).
//  3. Verify/Ahead/Behind/PausedSync are connection states in 8.x text but
//     REPLICATION states in 9.x JSON (the connection is "Connected"). The 9.x
//     renderer emits them faithfully as replication-state; both are benign.
//  4. A 9.x resource with no connections block collapses to "Connected"
//     (applyDRBD9Connection); the model always renders one connection, so that
//     collapse is not exercised here.
//  5. Insight message text differs wherever it quotes the state name (item 2).
func FuzzDRBDJSONTextDifferential(f *testing.F) {
	// POSITIVE CONTROL: a known bad set must produce the same non-empty verdict in
	// both dialects, or later agreement could be 0==0 from two silently-empty parsers.
	ctrl := []drbdFuzzRes{
		{minor: 0, conn: "StandAlone", disk: "UpToDate"},
		{minor: 1, conn: "Connected", disk: "Failed"},
	}
	for _, d := range drbdDialects() {
		info, ins := driveDRBD(f, d, ctrl)
		if info == nil || len(info.Resources) != len(ctrl) {
			f.Fatalf("positive control: %s parsed %+v, want %d resources — plumbing is vacuous", d.name, info, len(ctrl))
		}
		if worstClass(ins) != "CRIT" || len(ins) != 2 {
			f.Fatalf("positive control: %s verdict=%q count=%d, want CRIT/2: %+v", d.name, worstClass(ins), len(ins), ins)
		}
	}

	// Each resource is 3 bytes: conn index, disk index, minor/progress seed.
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0})       // Connected / UpToDate
	f.Add([]byte{1, 0, 1})       // StandAlone / UpToDate
	f.Add([]byte{0, 1, 2})       // Connected / Failed
	f.Add([]byte{2, 0, 3})       // peer-wait / UpToDate
	f.Add([]byte{3, 5, 4})       // SyncSource / Inconsistent (must NOT be CRIT)
	f.Add([]byte{4, 5, 5})       // SyncTarget / Inconsistent
	f.Add([]byte{0, 5, 6})       // Connected / Inconsistent, not syncing: CRIT
	f.Add([]byte{0, 3, 7, 1, 2}) // Outdated + trailing partial record
	f.Add([]byte{5, 4, 9, 6, 6, 10, 7, 7, 11, 8, 8, 12, 9, 9, 13, 10, 0, 14})
	f.Add([]byte{11, 0, 1, 12, 0, 2, 13, 0, 3, 14, 0, 4, 15, 0, 5}) // benign replication states

	f.Fuzz(func(t *testing.T, raw []byte) {
		res := drbdFuzzResFromBytes(raw)

		type obs struct {
			info *models.DRBDInfo
			ins  []models.Insight
		}
		got := map[string]obs{}
		for _, d := range drbdDialects() {
			info, ins := driveDRBD(t, d, res)
			got[d.name] = obs{info, ins}
			// Vacuity guard: every logical resource must have been consumed,
			// else a parser that drops records would agree by being empty.
			n := 0
			if info != nil {
				n = len(info.Resources)
			}
			if n != len(res) {
				t.Fatalf("%s consumed %d of %d logical resources — parse dropped records (model=%+v)", d.name, n, len(res), res)
			}
		}
		text, js := got["text8"], got["json9"]
		if len(text.ins) != len(js.ins) || worstClass(text.ins) != worstClass(js.ins) {
			t.Fatalf("DRBD JSON/text VERDICT DIVERGENCE: model=%+v\n text8 class=%s count=%d: %+v\n json9 class=%s count=%d: %+v",
				res, worstClass(text.ins), len(text.ins), text.ins, worstClass(js.ins), len(js.ins), js.ins)
		}
		for i := range text.ins {
			if text.ins[i].Level != js.ins[i].Level {
				t.Fatalf("DRBD JSON/text SEVERITY DIVERGENCE at insight %d: text=%q json=%q model=%+v\n text8: %+v\n json9: %+v",
					i, text.ins[i].Level, js.ins[i].Level, res, text.ins, js.ins)
			}
		}
	})
}

// drbdFuzzRes is the abstract resource model rendered to both dialects.
type drbdFuzzRes struct {
	minor int
	conn  string // abstract connection state, see drbdFuzzConns
	disk  string // local disk state (identical vocabulary in 8.x and 9.x)
	pct   int    // sync progress 0..99, used only for SyncSource/SyncTarget
}

// drbdFuzzConns is the abstract connection-state set (allowlist items 1-3 above
// explain what is deliberately absent or aliased). "PeerWait" is WFConnection
// (8.x) / Connecting (9.x); the Verify/Ahead/Behind/Paused entries are
// connection states in text and replication states in JSON.
var drbdFuzzConns = []string{
	"Connected", "StandAlone", "PeerWait", "SyncSource", "SyncTarget",
	"Disconnecting", "Unconnected", "Timeout", "BrokenPipe", "NetworkFailure",
	"ProtocolError", "TearDown", "VerifyS", "VerifyT", "Ahead", "Behind", "PausedSync",
}

var drbdFuzzDisks = []string{
	"UpToDate", "Failed", "Detached", "Outdated", "Diskless", "Inconsistent",
	"Consistent", "Attaching", "Negotiating", "DUnknown",
}

func drbdFuzzResFromBytes(raw []byte) []drbdFuzzRes {
	var out []drbdFuzzRes
	for i := 0; i+2 < len(raw) && len(out) < 8; i += 3 {
		out = append(out, drbdFuzzRes{
			minor: int(raw[i+2]) % 100,
			conn:  drbdFuzzConns[int(raw[i])%len(drbdFuzzConns)],
			disk:  drbdFuzzDisks[int(raw[i+1])%len(drbdFuzzDisks)],
			pct:   int(raw[i+2]) % 100,
		})
	}
	return out
}

func (r drbdFuzzRes) syncing() bool { return r.conn == "SyncSource" || r.conn == "SyncTarget" }

// kib is the out-of-sync amount for a progress percentage of a 100 MiB device.
func (r drbdFuzzRes) kib() int { return (100 - r.pct) * 1024 }

// renderDRBD8 renders /proc/drbd in the 8.4 layout (header, per-resource header
// line, stats line that parseDRBDProc must not mistake for a resource, optional
// progress line).
func renderDRBD8(res []drbdFuzzRes) string {
	var b strings.Builder
	b.WriteString("version: 8.4.11 (api:1/proto:86-101)\nsrcversion: 0123456789ABCDEF01234567 \n")
	for _, r := range res {
		conn := r.conn
		if conn == "PeerWait" {
			conn = "WFConnection"
		}
		fmt.Fprintf(&b, "%2d: cs:%s ro:Primary/Secondary ds:%s/UpToDate C r-----\n", r.minor, conn, r.disk)
		b.WriteString("    ns:0 nr:0 dw:0 dr:0 al:0 bm:0 lo:0 pe:0 ua:0 ap:0 ep:1 wo:f oos:0\n")
		if r.syncing() {
			fmt.Fprintf(&b, "\t[=>..................] sync'ed: %d.0%% (%d/102400)K\n", r.pct, r.kib())
		}
	}
	return b.String()
}

// renderDRBD9JSON renders `drbdsetup status --json all`. The types are modelled
// on the real tool output independently of the production drbd9Resource (extra
// keys the parser ignores, replication states carried per peer device).
func renderDRBD9JSON(res []drbdFuzzRes) string {
	type peerDev struct {
		Volume           int     `json:"volume"`
		ReplicationState string  `json:"replication-state"`
		PeerDiskState    string  `json:"peer-disk-state"`
		PercentInSync    float64 `json:"percent-in-sync"`
		OutOfSync        int     `json:"out-of-sync"`
	}
	type conn struct {
		PeerNodeID      int       `json:"peer-node-id"`
		Name            string    `json:"name"`
		ConnectionState string    `json:"connection-state"`
		PeerRole        string    `json:"peer-role"`
		PeerDevices     []peerDev `json:"peer_devices"`
	}
	type dev struct {
		Volume    int    `json:"volume"`
		Minor     int    `json:"minor"`
		DiskState string `json:"disk-state"`
		Size      int    `json:"size"`
	}
	type resource struct {
		Name        string `json:"name"`
		NodeID      int    `json:"node-id"`
		Role        string `json:"role"`
		Suspended   bool   `json:"suspended"`
		Devices     []dev  `json:"devices"`
		Connections []conn `json:"connections"`
	}
	doc := make([]resource, 0, len(res))
	for i, r := range res {
		connState, repl := r.conn, "Established"
		switch r.conn {
		case "PeerWait":
			connState = "Connecting"
		case "SyncSource", "SyncTarget":
			connState, repl = "Connected", r.conn
		case "VerifyS", "VerifyT", "Ahead", "Behind", "PausedSync":
			connState, repl = "Connected", r.conn
		}
		pd := peerDev{Volume: 0, ReplicationState: repl, PeerDiskState: "UpToDate", PercentInSync: 100}
		if r.syncing() {
			pd.PercentInSync, pd.OutOfSync = float64(r.pct), r.kib()
		}
		doc = append(doc, resource{
			Name: fmt.Sprintf("r%d", i), NodeID: 0, Role: "Primary",
			Devices:     []dev{{Volume: 0, Minor: r.minor, DiskState: r.disk, Size: 102400}},
			Connections: []conn{{PeerNodeID: 1, Name: "peer", ConnectionState: connState, PeerRole: "Secondary", PeerDevices: []peerDev{pd}}},
		})
	}
	b, _ := json.Marshal(doc)
	return string(b)
}

type drbdDialect struct {
	name   string
	bundle func([]drbdFuzzRes) *source.Bundle
}

func drbdDialects() []drbdDialect {
	return []drbdDialect{
		{"text8", func(res []drbdFuzzRes) *source.Bundle {
			b := source.NewBundle()
			b.PutFile("/proc/drbd", []byte(renderDRBD8(res)))
			return b
		}},
		{"json9", func(res []drbdFuzzRes) *source.Bundle {
			b := source.NewBundle()
			// 9.x /proc/drbd holds only the header, so the collector takes the
			// drbdsetup JSON path exactly as on a real 9.x host.
			b.PutFile("/proc/drbd", []byte("version: 9.1.4 (api:2/proto:86-121)\n"))
			b.PutCmd("drbdsetup", []string{"status", "--json", "all"}, renderDRBD9JSON(res), 0)
			return b
		}},
	}
}

// driveDRBD runs the real collector then the real analyzer for one dialect and
// returns the parsed info (nil when the collector reports DRBD absent) and the
// DRBD insights.
func driveDRBD(tb testing.TB, d drbdDialect, res []drbdFuzzRes) (*models.DRBDInfo, []models.Insight) {
	tb.Helper()
	prev := collectors.SetSource(source.NewReplay(d.bundle(res)))
	defer collectors.SetSource(prev)

	data, err := collectors.NewDRBDCollector().Collect(context.Background())
	if err != nil {
		tb.Fatalf("%s: Collect error: %v", d.name, err)
	}
	if data == nil {
		return nil, nil // absent: no resources configured, gate off
	}
	info, ok := data.(*models.DRBDInfo)
	if !ok {
		tb.Fatalf("%s: Collect returned %T, want *models.DRBDInfo", d.name, data)
	}
	thresh := DefaultThresholds(platform.EnvBareMetal)
	all := ApplyThresholds([]runner.Result{{Name: "DRBD", Data: info}}, thresh, platform.EnvBareMetal, platform.ContainerContext{})
	var ins []models.Insight
	for _, i := range all {
		if i.Check == "DRBD" {
			ins = append(ins, i)
		}
	}
	return info, ins
}
