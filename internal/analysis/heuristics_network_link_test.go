package analysis

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

func TestCarrierFlapping(t *testing.T) {
	t.Parallel()
	phys := func(n uint64) models.InterfaceInfo {
		return models.InterfaceInfo{Name: "eth0", Physical: true, CarrierKnown: true, CarrierChanges: n}
	}
	cases := []struct {
		name   string
		iface  models.InterfaceInfo
		uptime float64
		want   bool
	}{
		{"clean boot", phys(2), 3600, false},
		{"flaps within first day", phys(8), 7200, true},
		{"old one-off event on long uptime", phys(6), 90 * 86400, false},
		{"sustained flapping on long uptime", phys(400), 90 * 86400, true},
		{"virtual interface ignored", models.InterfaceInfo{Name: "tun0", CarrierKnown: true, CarrierChanges: 50}, 3600, false},
		{"wifi interface ignored", models.InterfaceInfo{Name: "wlan0", Physical: true, CarrierKnown: true, CarrierChanges: 400, WiFi: &models.WiFiInfo{}}, 3600, false},
		{"unknown counter ignored", models.InterfaceInfo{Name: "eth0", Physical: true, CarrierChanges: 50}, 3600, false},
	}
	for _, c := range cases {
		if got := CarrierFlapping(c.iface, c.uptime); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestTxDropsHigh(t *testing.T) {
	t.Parallel()
	if TxDropsHigh(50, 100) {
		t.Error("below absolute floor must not fire")
	}
	if TxDropsHigh(500, 10_000_000) {
		t.Error("tiny ratio must not fire")
	}
	if !TxDropsHigh(5000, 1_000_000) {
		t.Error("0.5% TX drops must fire")
	}
}

func TestCheckLinkAndLoss_Insights(t *testing.T) {
	t.Parallel()
	net := models.NetworkInfo{
		UptimeSec: 3600,
		Interfaces: []models.InterfaceInfo{{
			Name: "eth0", Physical: true, CarrierKnown: true, CarrierChanges: 9,
			TxDrops: 5000, TxPackets: 1_000_000,
		}},
	}
	out := checkLinkAndLoss(net)
	if !hasInsightMsg(out, "WARN", "link flapped 9 times") {
		t.Errorf("missing flap WARN: %+v", out)
	}
	if !hasInsightMsg(out, "WARN", "dropped TX packets") {
		t.Errorf("missing TX drop WARN: %+v", out)
	}
}

func TestEphemeralPortLevel(t *testing.T) {
	t.Parallel()
	mk := func(lo, hi, tw, inuse int) models.NetworkInfo {
		return models.NetworkInfo{EphemeralPortLow: lo, EphemeralPortHigh: hi, TimeWaitCount: tw, TCPInUse: inuse}
	}
	if lv, _, _ := EphemeralPortLevel(mk(32768, 60999, 20000, 100)); lv != "" {
		t.Errorf("default range must not fire, got %q", lv)
	}
	if lv, _, _ := EphemeralPortLevel(mk(0, 0, 900, 0)); lv != "" {
		t.Errorf("unreadable range must not fire, got %q", lv)
	}
	if lv, _, _ := EphemeralPortLevel(mk(32768, 33267, 100, 10)); lv != "" {
		t.Errorf("narrow but idle must not fire, got %q", lv)
	}
	if lv, _, _ := EphemeralPortLevel(mk(32768, 33267, 450, 10)); lv != "WARN" {
		t.Errorf("92%% used must WARN, got %q", lv)
	}
	if lv, _, _ := EphemeralPortLevel(mk(32768, 33267, 500, 100)); lv != "CRIT" {
		t.Errorf("exhausted must CRIT, got %q", lv)
	}
}

func TestCheckNetwork_LowConntrackMax(t *testing.T) {
	t.Parallel()
	out := checkNetwork(models.NetworkInfo{ConntrackUsedPct: 90, ConntrackMax: 512})
	if !hasInsightMsg(out, "CRIT", "nf_conntrack_max is only 512") {
		t.Errorf("low conntrack max not called out: %+v", out)
	}
}

func TestCheckEphemeralPorts_Insights(t *testing.T) {
	t.Parallel()
	mk := func(tw int) models.NetworkInfo {
		return models.NetworkInfo{EphemeralPortLow: 32768, EphemeralPortHigh: 33267, TimeWaitCount: tw, TCPInUse: 10}
	}
	if out := checkEphemeralPorts(mk(100)); len(out) != 0 {
		t.Errorf("healthy narrow range must not fire: %+v", out)
	}
	if out := checkEphemeralPorts(mk(450)); !hasInsightMsg(out, "WARN", "ephemeral port range 32768-33267 is only 500 ports") {
		t.Errorf("missing ephemeral WARN: %+v", out)
	}
	if out := checkEphemeralPorts(mk(600)); !hasInsightMsg(out, "CRIT", "EADDRNOTAVAIL") {
		t.Errorf("missing ephemeral CRIT: %+v", out)
	}
	// Reaches the insight through the aggregate check too.
	if out := checkLinkAndLoss(mk(600)); !hasInsightMsg(out, "CRIT", "ephemeral port range") {
		t.Errorf("checkLinkAndLoss dropped the ephemeral insight: %+v", out)
	}
}

func TestTxDropPct(t *testing.T) {
	t.Parallel()
	if got := txDropPct(0, 0); got != 0 {
		t.Errorf("no traffic must be 0%%, got %v", got)
	}
	if got := txDropPct(1, 3); got != 25 {
		t.Errorf("1 drop of 4 total = 25%%, got %v", got)
	}
}

func TestCheckLinkAndLoss_UnsafeInterfaceName(t *testing.T) {
	t.Parallel()
	net := models.NetworkInfo{
		UptimeSec: 3600,
		Interfaces: []models.InterfaceInfo{{
			Name: "eth0; rm -rf /", Physical: true, CarrierKnown: true, CarrierChanges: 9,
		}},
	}
	for _, in := range checkLinkAndLoss(net) {
		for _, ev := range in.Hints {
			if strings.Contains(ev, "rm -rf") {
				t.Errorf("unsafe interface name leaked into a suggested command: %q", ev)
			}
		}
	}
}
