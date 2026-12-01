//go:build linux

package collectors

import (
	"strings"
	"testing"

	gopsutilnet "github.com/shirou/gopsutil/v4/net"
)

// A real IPv6-only Scaleway Instance: the kernel's default route is a
// link-local router on eth0, plus the loopback "unreachable" default entry.
const ipv6RouteIPv6Only = `20010bc81d9032400000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0
fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo
`

func TestParseIPv6DefaultRoute_LinkLocalGatewayKeepsZone(t *testing.T) {
	t.Parallel()
	got := parseIPv6DefaultRoute(strings.NewReader(ipv6RouteIPv6Only))
	if got.GatewayIP != "fe80::1%eth0" || got.Iface != "eth0" {
		t.Errorf("parseIPv6DefaultRoute = %+v, want gateway fe80::1%%eth0 on eth0", got)
	}
}

func TestParseIPv6DefaultRoute_GlobalGatewayHasNoZone(t *testing.T) {
	t.Parallel()
	in := "00000000000000000000000000000000 00 00000000000000000000000000000000 00 20010db8000000000000000000000001 00000400 00000001 00000000 00000003 ens3\n"
	got := parseIPv6DefaultRoute(strings.NewReader(in))
	if got.GatewayIP != "2001:db8::1" || got.Iface != "ens3" {
		t.Errorf("parseIPv6DefaultRoute = %+v, want gateway 2001:db8::1 on ens3", got)
	}
}

func TestParseIPv6DefaultRoute_LowestMetricWins(t *testing.T) {
	t.Parallel()
	in := "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000002 00000400 00000001 00000000 00000003 wlan0\n" +
		"00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 eth0\n"
	got := parseIPv6DefaultRoute(strings.NewReader(in))
	if got.Iface != "eth0" {
		t.Errorf("parseIPv6DefaultRoute picked %+v, want the metric-0x64 route on eth0", got)
	}
}

func TestParseIPv6DefaultRoute_OnlyLoopbackRejectIsNoRoute(t *testing.T) {
	t.Parallel()
	in := "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n"
	if got := parseIPv6DefaultRoute(strings.NewReader(in)); got != (routeInfo{}) {
		t.Errorf("parseIPv6DefaultRoute = %+v, want no route (reject entry on lo)", got)
	}
}

func TestParseIPv6DefaultRoute_RejectFlagSkipped(t *testing.T) {
	t.Parallel()
	in := "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000200 eth0\n"
	if got := parseIPv6DefaultRoute(strings.NewReader(in)); got != (routeInfo{}) {
		t.Errorf("parseIPv6DefaultRoute = %+v, want no route (RTF_REJECT)", got)
	}
}

func TestFirstGlobalIPv6(t *testing.T) {
	t.Parallel()
	addrs := gopsutilnet.InterfaceAddrList{
		{Addr: "fe80::1/64"},
		{Addr: "2001:db8::5/64"},
	}
	if got := firstGlobalIPv6(addrs); got != "2001:db8::5" {
		t.Errorf("firstGlobalIPv6 = %q, want 2001:db8::5 (link-local skipped)", got)
	}
	if got := firstGlobalIPv6(gopsutilnet.InterfaceAddrList{{Addr: "fe80::1/64"}, {Addr: "10.0.0.2/24"}}); got != "" {
		t.Errorf("firstGlobalIPv6 = %q, want empty (only link-local and IPv4)", got)
	}
}

func TestInternetProbeTarget(t *testing.T) {
	t.Parallel()
	if got := internetProbeTarget("fe80::1%eth0"); got != "2001:4860:4860::8888" {
		t.Errorf("IPv6 gateway: target = %q, want the IPv6 probe address", got)
	}
	if got := internetProbeTarget("192.168.1.1"); got != "8.8.8.8" {
		t.Errorf("IPv4 gateway: target = %q, want 8.8.8.8", got)
	}
	if got := internetProbeTarget(""); got != "8.8.8.8" {
		t.Errorf("no gateway: target = %q, want 8.8.8.8", got)
	}
}
