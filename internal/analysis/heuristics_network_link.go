package analysis

import (
	"fmt"

	"github.com/keyorixhq/dashdiag/internal/models"
)

const (
	// carrierFlapMin is the minimum carrier_changes count (link up/down
	// transitions since boot) before an interface is considered flapping; a clean
	// boot typically records 1-2.
	carrierFlapMin = 5
	// carrierFlapPerDay: the count is cumulative since boot, so it must also
	// exceed this many transitions per day of uptime (floor of one day) or a
	// one-time cable swap months ago would fire forever.
	carrierFlapPerDay = 2.0

	txDropAbsFloor  = 100
	txDropRateLimit = 0.001 // 0.1% of transmitted+dropped packets

	// narrowEphemeralRange is the port-range size below which outbound
	// connections are capped to a handful of concurrent flows per destination.
	narrowEphemeralRange = 1000
	// lowConntrackMax is an nf_conntrack_max small enough to fill quickly.
	lowConntrackMax = 1024
)

// checkLinkAndLoss reports link instability and packet/socket exhaustion that
// the plain interface checks miss: carrier flaps, TX drops, a narrow ephemeral
// port range under load. (A low nf_conntrack_max is folded into the conntrack
// fill insight in checkNetwork.)
func checkLinkAndLoss(net models.NetworkInfo) []models.Insight {
	var out []models.Insight
	for _, iface := range net.Interfaces {
		safe := netSafeIfacePlaceholder
		if looksLikeSafeToken(iface.Name) {
			safe = iface.Name
		}
		if CarrierFlapping(iface, net.UptimeSec) {
			out = append(out, insight("WARN", catNetwork,
				fmt.Sprintf("%s link flapped %d times since boot — check cable, SFP/transceiver or switch port (suspend/resume also bumps this counter)", iface.Name, iface.CarrierChanges),
				[]string{
					"to inspect: cat /sys/class/net/" + safe + "/carrier_changes",
					"to inspect: ethtool " + safe,
					"to inspect: dmesg | grep -i '" + safe + ".*link'",
				}))
		}
		if TxDropsHigh(iface.TxDrops, iface.TxPackets) {
			out = append(out, insight("WARN", catNetwork,
				fmt.Sprintf("%s has %d dropped TX packets (%.2f%% of transmitted) — qdisc/queue overflow or driver/link problem", iface.Name, iface.TxDrops, txDropPct(iface.TxDrops, iface.TxPackets)),
				[]string{
					"to inspect: ip -s link show " + safe,
					"to inspect: tc -s qdisc show dev " + safe,
				}))
		}
	}
	return append(out, checkEphemeralPorts(net)...)
}

// CarrierFlapping is shared with dsd net so the two verdicts cannot drift.
// Wi-Fi interfaces are excluded: suspend/resume and roaming between access
// points legitimately bump carrier_changes, so the counter is not a link-fault signal there.
func CarrierFlapping(iface models.InterfaceInfo, uptimeSec float64) bool {
	if iface.WiFi != nil || !iface.Physical || !iface.CarrierKnown || iface.CarrierChanges < carrierFlapMin {
		return false
	}
	days := uptimeSec / 86400
	if days < 1 {
		days = 1
	}
	return float64(iface.CarrierChanges)/days >= carrierFlapPerDay
}

func txDropPct(drops, packets uint64) float64 {
	total := drops + packets
	if total == 0 {
		return 0
	}
	return float64(drops) / float64(total) * 100
}

// TxDropsHigh is shared with dsd net.
func TxDropsHigh(drops, packets uint64) bool {
	if drops <= txDropAbsFloor {
		return false
	}
	return float64(drops)/float64(drops+packets) > txDropRateLimit
}

// EphemeralPortLevel classifies ephemeral-port-range exhaustion ("CRIT"/"WARN"/"")
// and returns the range size and the sockets occupying it. Shared with dsd net.
func EphemeralPortLevel(net models.NetworkInfo) (level string, size, used int) {
	if net.EphemeralPortHigh == 0 {
		return "", 0, 0
	}
	size = net.EphemeralPortHigh - net.EphemeralPortLow + 1
	if size >= narrowEphemeralRange {
		return "", size, 0
	}
	used = net.TimeWaitCount + net.TCPInUse
	switch {
	case used >= size:
		level = "CRIT"
	case used*100 >= size*80:
		level = "WARN"
	}
	return level, size, used
}

func checkEphemeralPorts(net models.NetworkInfo) []models.Insight {
	level, size, used := EphemeralPortLevel(net)
	if level == "" {
		return nil
	}
	return []models.Insight{insight(level, catNetwork,
		fmt.Sprintf("ephemeral port range %d-%d is only %d ports and %d TCP sockets (in use + TIME_WAIT) occupy it — new outbound connections will fail with EADDRNOTAVAIL",
			net.EphemeralPortLow, net.EphemeralPortHigh, size, used),
		[]string{
			"to inspect: cat /proc/sys/net/ipv4/ip_local_port_range",
			"to fix: sysctl -w net.ipv4.ip_local_port_range=\"32768 60999\"",
		})}
}
