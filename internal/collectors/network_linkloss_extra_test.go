//go:build linux

package collectors

import (
	"testing"

	gopsutilnet "github.com/shirou/gopsutil/v4/net"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

func TestReadIfaceCarrier_PhysicalDeviceSymlink(t *testing.T) {
	withCombinedFixture(t, nil, map[string]string{
		"/sys/class/net/eth0/device": "../../../0000:00:03.0",
	}, func(b *source.Bundle) {
		b.PutFile("/sys/class/net/eth0/carrier_changes", []byte("3\n"))
		b.PutFile("/sys/class/net/br0/carrier_changes", []byte("1\n"))
	})
	n, known, physical := readIfaceCarrier("eth0")
	if n != 3 || !known || !physical {
		t.Errorf("eth0 = %d known=%v physical=%v, want 3 true true", n, known, physical)
	}
	if _, known, physical := readIfaceCarrier("br0"); !known || physical {
		t.Errorf("br0 known=%v physical=%v, want a known virtual interface", known, physical)
	}
	if _, known, physical := readIfaceCarrier("eth9"); known || physical {
		t.Errorf("absent iface known=%v physical=%v, want neither", known, physical)
	}
}

func TestReadUptimeSec(t *testing.T) {
	cases := []struct {
		name string
		seed func(b *source.Bundle)
		want float64
	}{
		{"normal", func(b *source.Bundle) { b.PutFile("/proc/uptime", []byte("12345.67 23456.78\n")) }, 12345.67},
		{"empty file", func(b *source.Bundle) { b.PutFile("/proc/uptime", []byte("\n")) }, 0},
		{"unreadable", func(*source.Bundle) {}, 0},
	}
	for _, c := range cases {
		withFixtureSource(t, c.seed)
		if got := readUptimeSec(); got != c.want {
			t.Errorf("%s: readUptimeSec() = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestIfaceUp(t *testing.T) {
	t.Parallel()
	ifaces := gopsutilnet.InterfaceStatList{
		{Name: "eth0", Flags: []string{"up", "broadcast"}},
		{Name: "eth1", Flags: []string{"broadcast"}},
	}
	cases := map[string]bool{"eth0": true, "eth1": false, "missing": false}
	for name, want := range cases {
		if got := ifaceUp(ifaces, name); got != want {
			t.Errorf("ifaceUp(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestParseTCPCounters_MalformedPortRangeAndInuse(t *testing.T) {
	cases := []struct {
		name  string
		rng   string
		inuse string
	}{
		{"one field", "32768\n", "x"},
		{"non-numeric", "low high\n", "NaN"},
		{"inverted", "60999 32768\n", "40"},
	}
	for _, c := range cases {
		withFixtureSource(t, func(b *source.Bundle) {
			b.PutFile("/proc/net/sockstat", []byte("TCP: inuse "+c.inuse+" orphan 0 tw 1 alloc 1 mem 1\n"))
			b.PutFile("/proc/net/netstat", []byte("TcpExt: SyncookiesSent\nTcpExt: 0\n"))
			b.PutFile("/proc/sys/net/ipv4/ip_local_port_range", []byte(c.rng))
		})
		info := &models.NetworkInfo{}
		parseTCPCounters(info)
		if info.EphemeralPortLow != 0 || info.EphemeralPortHigh != 0 {
			t.Errorf("%s: malformed range must be ignored, got %d-%d", c.name, info.EphemeralPortLow, info.EphemeralPortHigh)
		}
		if c.inuse == "x" || c.inuse == "NaN" {
			if info.TCPInUse != 0 {
				t.Errorf("%s: unparseable inuse must stay 0, got %d", c.name, info.TCPInUse)
			}
		}
	}
}
