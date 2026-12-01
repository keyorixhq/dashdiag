//go:build linux

package collectors

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

func TestReadIfaceCarrier(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutFile("/sys/class/net/eth0/carrier_changes", []byte("17\n"))
		b.PutFile("/sys/class/net/eth1/carrier_changes", []byte("garbage\n"))
	})
	if n, known, _ := readIfaceCarrier("eth0"); !known || n != 17 {
		t.Errorf("eth0 = %d known=%v, want 17 true", n, known)
	}
	if _, known, _ := readIfaceCarrier("eth1"); known {
		t.Error("garbage carrier_changes must be reported unknown, not 0")
	}
	if _, known, _ := readIfaceCarrier("eth2"); known {
		t.Error("missing carrier_changes must be reported unknown")
	}
}

func TestParseTCPCounters_PortRangeInUseConntrackMax(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutFile("/proc/net/sockstat", []byte("sockets: used 100\nTCP: inuse 40 orphan 0 tw 700 alloc 50 mem 3\n"))
		b.PutFile("/proc/net/netstat", []byte("TcpExt: SyncookiesSent TCPSynRetrans\nTcpExt: 0 0\n"))
		b.PutFile("/proc/sys/net/ipv4/ip_local_port_range", []byte("32768\t33267\n"))
		b.PutFile("/proc/sys/net/netfilter/nf_conntrack_count", []byte("450\n"))
		b.PutFile("/proc/sys/net/netfilter/nf_conntrack_max", []byte("512\n"))
	})
	info := &models.NetworkInfo{}
	parseTCPCounters(info)
	if info.TCPInUse != 40 || info.TimeWaitCount != 700 {
		t.Errorf("inuse=%d tw=%d", info.TCPInUse, info.TimeWaitCount)
	}
	if info.EphemeralPortLow != 32768 || info.EphemeralPortHigh != 33267 {
		t.Errorf("port range = %d-%d", info.EphemeralPortLow, info.EphemeralPortHigh)
	}
	if info.ConntrackMax != 512 || info.ConntrackUsedPct < 87 || info.ConntrackUsedPct > 88 {
		t.Errorf("conntrack max=%d pct=%.1f", info.ConntrackMax, info.ConntrackUsedPct)
	}
}
