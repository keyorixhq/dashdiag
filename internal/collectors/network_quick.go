package collectors

import (
	"bufio"
	"context"
	"encoding/hex"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	goping "github.com/prometheus-community/pro-bing"
	gopsutilnet "github.com/shirou/gopsutil/v4/net"

	"github.com/keyorixhq/dashdiag/internal/debug"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/platform"
)

const (
	nqCatNetwork  = "Network"
	nqKeyHost     = "host"
	nqKeyMode     = "mode"
	nqSysClassNet = "/sys/class/net/"
	nqKeyPort     = "port"
	nqOSLinux     = "linux"
	nqOSDarwin    = "darwin"
	nqKeyErr      = "err"
)

type NetworkCollector struct{}

func NewNetworkCollector() *NetworkCollector { return &NetworkCollector{} }

func (c *NetworkCollector) Name() string           { return nqCatNetwork }
func (c *NetworkCollector) Timeout() time.Duration { return 15 * time.Second }

var skipIfaceExact = map[string]bool{"lo": true, "docker0": true}
var skipIfacePrefixes = []string{"veth", "br-", "virbr"}

func shouldSkipIface(name string) bool {
	if skipIfaceExact[name] {
		return true
	}
	for _, p := range skipIfacePrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func (c *NetworkCollector) Collect(ctx context.Context) (any, error) {
	result := &models.NetworkInfo{}

	// macOS: build USB interface map upfront from networksetup
	darwinUSB := map[string]string{}
	if runtime.GOOS == nqOSDarwin {
		darwinUSB = darwinUSBInterfaces(ctx)
	}

	var ifaces gopsutilnet.InterfaceStatList
	if err := cachedJSON("gopsutil/net/interfaces", func() (any, error) {
		return gopsutilnet.InterfacesWithContext(ctx)
	}, &ifaces); err != nil {
		result.InterfacesUnreadable = true
	}
	var ioCounters []gopsutilnet.IOCountersStat
	if err := cachedJSON("gopsutil/net/iocounters", func() (any, error) {
		return gopsutilnet.IOCountersWithContext(ctx, true)
	}, &ioCounters); err != nil {
		// Without the counters every interface reads 0 drops/errors: not measured,
		// not clean. InterfacesUnreadable covers "link state, errors and drops".
		result.InterfacesUnreadable = true
	}
	counterMap := make(map[string]gopsutilnet.IOCountersStat, len(ioCounters))
	for _, cnt := range ioCounters {
		counterMap[cnt.Name] = cnt
	}
	for _, iface := range ifaces {
		if shouldSkipIface(iface.Name) {
			continue
		}
		up := slices.Contains(iface.Flags, "up")
		ip := firstIPv4(iface.Addrs)
		if ip == "" {
			// IPv6-only interface (e.g. a cloud Instance with no public IPv4):
			// show its global IPv6 address so it is not hidden as "no IP".
			ip = firstGlobalIPv6(iface.Addrs)
		}
		cnt := counterMap[iface.Name]
		isUSB, driver := readIfaceUSB(iface.Name)
		carrier, carrierKnown, physical := readIfaceCarrier(iface.Name)
		// macOS: override with networksetup detection
		if portName, ok := darwinUSB[iface.Name]; ok {
			isUSB = true
			if driver == "" {
				driver = portName // e.g. "USB 10/100/1G/2.5G LAN"
			}
		}
		result.Interfaces = append(result.Interfaces, models.InterfaceInfo{
			Name:           iface.Name,
			Up:             up,
			IP:             ip,
			RxDrops:        cnt.Dropin,
			TxDrops:        cnt.Dropout,
			RxErrors:       cnt.Errin,
			TxErrors:       cnt.Errout,
			RxPackets:      cnt.PacketsRecv,
			TxPackets:      cnt.PacketsSent,
			SpeedMbps:      readIfaceSpeed(iface.Name),
			MTU:            iface.MTU,
			CarrierChanges: carrier,
			CarrierKnown:   carrierKnown,
			Physical:       physical,
			IsUSB:          isUSB,
			Driver:         driver,
			WiFi:           collectWiFiInfo(iface.Name),
		})
	}

	result.UptimeSec = readUptimeSec() // lets heuristics judge carrier flaps per day

	route := detectDefaultGateway(ctx)
	debug.Log(ctx, nqCatNetwork, "gateway", "ip", route.GatewayIP, "iface", route.Iface)

	// Detect primary interface state by scanning all interfaces (before skip filter).
	if route.Iface != "" {
		result.PrimaryInterface = route.Iface
		result.PrimaryInterfaceDown = !ifaceUp(ifaces, route.Iface)
	}

	probeConnectivity(ctx, route.GatewayIP, route.SrcIP, result)

	var conns []gopsutilnet.ConnectionStat
	if err := cachedJSON("gopsutil/net/connections/tcp", func() (any, error) {
		return gopsutilnet.ConnectionsWithContext(ctx, "tcp")
	}, &conns); err != nil {
		result.ConnectionsUnreadable = true
	}
	for _, conn := range conns {
		if conn.Status == "CLOSE_WAIT" {
			result.CloseWaitCount++
		}
	}

	// SteamOS Wi-Fi + Remote Play profile (Spec 20 + 22B) — zero cost off-SteamOS.
	if SteamOSAvailable() {
		result.SteamOSWifi = collectSteamOSWifi(ctx)
	}
	return result, nil
}

// connectivityProbe holds the live network-probe results (ping RTT/loss + DNS
// resolution time). Routed through the source cache so the recorded latencies
// replay deterministically instead of re-pinging / re-resolving on the replay box.
type connectivityProbe struct {
	GatewayMs           float64 `json:"gateway_ms"`
	GatewayLoss         float64 `json:"gateway_loss"`
	GatewayICMPBlocked  bool    `json:"gateway_icmp_blocked"`
	InternetMs          float64 `json:"internet_ms"`
	InternetLoss        float64 `json:"internet_loss"`
	InternetICMPBlocked bool    `json:"internet_icmp_blocked"`
	DNSMs               float64 `json:"dns_ms"`
	DNSFailed           bool    `json:"dns_failed"`
}

func probeConnectivity(ctx context.Context, gatewayIP, srcIP string, result *models.NetworkInfo) {
	// This is the one outbound-to-the-internet call in default `dsd health`
	// (ping 8.8.8.8, resolve github.com) — every other check reads local
	// files/sockets. Skip it unless network is allowed (see platform.
	// NetworkAllowed — off by default) rather than reporting a misleading
	// "unreachable"/"DNS failed" result: ConnectivityProbeDisabled tells the
	// heuristic this is unmeasured, not a real finding. sourceIsReplaying
	// short-circuits the gate under `dsd replay` — a replay must serve the
	// recorded probe from the bundle, never fabricate "skipped" over it.
	if !platform.NetworkAllowed() && !sourceIsReplaying() {
		result.ConnectivityProbeDisabled = true
		result.Bonds = collectBonds()
		return
	}

	var p connectivityProbe
	// cachedJSON records the probe on a live/capture pass and serves it on replay
	// WITHOUT re-running ping/DNS — those are live network ops that would otherwise
	// hit the replaying machine. The gateway IP is deterministic on replay (derived
	// from captured route reads), so a single fixed key is stable. An unreadable
	// probe (recording gap, or an empty/garbled cache blob) decodes to the zero
	// value — 0 ms latency, DNS ok — which would read as a healthy network, so it
	// is reported as not measured instead.
	if err := cachedJSON("net/connectivity", func() (any, error) {
		return runConnectivityProbes(ctx, gatewayIP, srcIP), nil
	}, &p); err != nil {
		debug.Log(ctx, nqCatNetwork, "probe unreadable", "err", err)
		result.ConnectivityProbeDisabled = true
		result.Bonds = collectBonds()
		return
	}
	debug.Log(ctx, nqCatNetwork, "probe results",
		"gw_ms", p.GatewayMs, "gw_loss_pct", p.GatewayLoss,
		"inet_ms", p.InternetMs, "inet_loss_pct", p.InternetLoss,
		"dns_ms", p.DNSMs, "dns_failed", p.DNSFailed)
	result.GatewayPingMs = p.GatewayMs
	result.GatewayPacketLossPct = p.GatewayLoss
	result.InternetPingMs = p.InternetMs
	result.InternetPacketLossPct = p.InternetLoss
	result.DNSResolvesMs = p.DNSMs
	result.DNSFailed = p.DNSFailed
	// Mark ICMP as blocked if either probe fell back to TCP.
	result.ICMPBlocked = p.GatewayICMPBlocked || p.InternetICMPBlocked

	// Bond health — reads /proc/net/bonding/* (no-op if no bonds)
	result.Bonds = collectBonds()
}

// runConnectivityProbes performs the live network probes (gateway + internet ping,
// DNS resolution timing) concurrently. Pure live I/O — the caller routes it through
// the source cache so replay reproduces the captured result without re-probing.
func runConnectivityProbes(ctx context.Context, gatewayIP, srcIP string) connectivityProbe {
	var p connectivityProbe
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		if gatewayIP != "" {
			p.GatewayMs, p.GatewayLoss, p.GatewayICMPBlocked = pingRTT(ctx, gatewayIP, srcIP)
		} else {
			p.GatewayMs, p.GatewayLoss = -1, 100
		}
	}()
	go func() {
		defer wg.Done()
		p.InternetMs, p.InternetLoss, p.InternetICMPBlocked = pingRTT(ctx, internetProbeTarget(gatewayIP), "")
	}()
	go func() {
		defer wg.Done()
		dnsCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		start := time.Now()
		_, err := net.DefaultResolver.LookupHost(dnsCtx, "github.com")
		if err != nil {
			p.DNSFailed = true
			p.DNSMs = -1
			return
		}
		p.DNSMs = float64(time.Since(start).Milliseconds())
	}()
	wg.Wait()
	return p
}

// internetProbeTarget picks the public address to ping: Google's IPv6 DNS
// when the default gateway is IPv6 (an IPv6-only host cannot reach 8.8.8.8),
// 8.8.8.8 otherwise.
func internetProbeTarget(gatewayIP string) string {
	if strings.Contains(gatewayIP, ":") {
		return "2001:4860:4860::8888"
	}
	return "8.8.8.8"
}

func firstIPv4(addrs gopsutilnet.InterfaceAddrList) string {
	for _, addr := range addrs {
		a, _, err := net.ParseCIDR(addr.Addr)
		if err == nil && a.To4() != nil {
			return a.String()
		}
	}
	return ""
}

// firstGlobalIPv6 returns the first global-unicast IPv6 address (not
// link-local, not loopback), or "" when the interface has none.
func firstGlobalIPv6(addrs gopsutilnet.InterfaceAddrList) string {
	for _, addr := range addrs {
		a, _, err := net.ParseCIDR(addr.Addr)
		if err == nil && a.To4() == nil && a.IsGlobalUnicast() {
			return a.String()
		}
	}
	return ""
}

// pingRTT tries privileged ICMP, then unprivileged UDP, then TCP as a
// privilege-free fallback. Returns (average RTT in ms, packet loss pct,
// icmpBlocked). icmpBlocked is true when ICMP was unavailable or failed
// and TCP was used instead — callers can surface this in UX.
// RTT is -1 on total failure.
//
// Optimisation: when icmpAvailable() returns false (typical Linux non-root
// user with restrictive ping_group_range and no CAP_NET_RAW), skip both
// ICMP attempts entirely. This avoids producing two EPERM syscalls per
// host per run — important for systems with auditd or SOC log monitoring
// that would otherwise see denied raw-socket attempts on every cron run.
func pingRTT(ctx context.Context, host, srcIP string) (ms, lossPct float64, icmpBlocked bool) {
	// On Linux, prefer system ping binary — reliable across all configurations
	// (bonds, VMs, containers, multiple default routes) without raw socket quirks.
	if runtime.GOOS == nqOSLinux {
		if ms, loss, ok := sysPing(ctx, host, srcIP); ok {
			return reachableRTT(ms), loss, false
		}
		// sysPing failed (no ping binary?) — fall through to pro-bing
	}
	if !icmpAvailable() {
		debug.Log(ctx, nqCatNetwork, "ICMP unavailable for this process — skipping to TCP", nqKeyHost, host)
		if ms, ok := tcpProbe(ctx, host); ok {
			return ms, 0, true
		}
		debug.Log(ctx, nqCatNetwork, "all probes failed", nqKeyHost, host)
		return -1, 100, false
	}
	for _, privileged := range []bool{true, false} {
		if ctx.Err() != nil {
			return -1, 100, false
		}
		if ms, loss, ok := tryOnePing(ctx, host, srcIP, privileged); ok {
			return reachableRTT(ms), loss, false
		}
	}
	// ICMP detection said it should work but probes failed anyway.
	// Fall back to TCP — this can happen if e.g. iptables blocks ICMP
	// despite our process having permission to send it.
	if ms, ok := tcpProbe(ctx, host); ok {
		debug.Log(ctx, nqCatNetwork, "ICMP probes failed despite availability — TCP fallback", nqKeyHost, host, "ms", ms)
		return ms, 0, true
	}
	debug.Log(ctx, nqCatNetwork, "all probes failed", nqKeyHost, host)
	return -1, 100, false
}

// reachableRTT keeps a probe that got replies off the -1 "unreachable"
// sentinel. The RTT comes from a timestamp in the reply payload, so one forged
// echo reply with a future timestamp gives a negative average; callers read any
// negative RTT as "no response" and skip the packet-loss check (#1205). Replies
// did arrive, so report 0 ms rather than unreachable.
func reachableRTT(ms float64) float64 {
	if ms < 0 || math.IsNaN(ms) {
		return 0
	}
	return ms
}

// icmpAvailable reports whether this process can send ICMP probes
// without hitting EPERM. Cached via sync.Once — capabilities and
// ping_group_range don't change at runtime.
//
// On Linux, ICMP works if either:
//  1. Process has CAP_NET_RAW (raw ICMP socket), OR
//  2. Process GID (or any supplementary GID) is inside
//     /proc/sys/net/ipv4/ping_group_range (unprivileged ICMP via UDP).
//
// On non-Linux platforms (macOS), ICMP semantics differ; return true
// and let the existing privileged/unprivileged pro-bing fallback handle it.
var (
	icmpAvailableOnce  sync.Once
	icmpAvailableValue bool
)

func icmpAvailable() bool {
	icmpAvailableOnce.Do(func() {
		icmpAvailableValue = detectICMPAvailability()
	})
	return icmpAvailableValue
}

func detectICMPAvailability() bool {
	if runtime.GOOS != nqOSLinux {
		return true
	}
	if hasCapNetRaw() {
		return true
	}
	if gidInPingGroupRange() {
		return true
	}
	return false
}

// hasCapNetRaw reads /proc/self/status and checks the effective
// capabilities bitmap for CAP_NET_RAW (capability 13).
func hasCapNetRaw() bool {
	data, err := readFile("/proc/self/status")
	if err != nil {
		return false
	}
	return parseCapEffHasNetRaw(string(data))
}

func parseCapEffHasNetRaw(status string) bool {
	for line := range strings.SplitSeq(status, "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 2 {
			return false
		}
		capBits, err := strconv.ParseUint(parts[1], 16, 64)
		if err != nil {
			return false
		}
		const capNetRaw = 13 // see capabilities(7) man page
		return capBits&(1<<capNetRaw) != 0
	}
	return false
}

// gidInPingGroupRange reads /proc/sys/net/ipv4/ping_group_range and
// checks whether the process's primary or supplementary GIDs fall
// inside the allowed range. "1 0" (low > high) means no groups allowed.
func gidInPingGroupRange() bool {
	data, err := readFile("/proc/sys/net/ipv4/ping_group_range")
	if err != nil {
		return false
	}
	low, high, ok := parsePingGroupRange(string(data))
	if !ok {
		return false
	}
	gids := []int{os.Getgid()}
	if sup, err := os.Getgroups(); err == nil {
		gids = append(gids, sup...)
	}
	for _, g := range gids {
		if g >= low && g <= high {
			return true
		}
	}
	return false
}

func parsePingGroupRange(s string) (low, high int, ok bool) {
	fields := strings.Fields(s)
	if len(fields) != 2 {
		return 0, 0, false
	}
	l, err1 := strconv.Atoi(fields[0])
	h, err2 := strconv.Atoi(fields[1])
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	if l > h {
		// "1 0" — explicit "no groups allowed" sentinel.
		return 0, 0, false
	}
	return l, h, true
}

// sysPing runs the system /bin/ping with a specific source IP.
// Used when pro-bing Source binding is unreliable (multi-route scenarios).
func sysPing(ctx context.Context, host, srcIP string) (ms, lossPct float64, ok bool) {
	pCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// -c 5 (not 2): with only 2 packets, loss can only be 0/50/100% — a single
	// routine dropped ICMP reply (Wi-Fi, a busy link, a rate-limiting gateway)
	// reads as 50% and jumps straight to CRIT (the 10-50% WARN band is
	// unreachable). 5 packets restore that granularity (one drop = 20% = WARN).
	// -i 0.2 (the non-root minimum interval) keeps 5 packets fast (~1s) instead
	// of the default 1s-apart cadence, which wouldn't fit the timeout below.
	args := []string{"-c", "5", "-i", "0.2", "-W", "1"}
	if srcIP != "" {
		args = append(args, "-I", srcIP)
	}
	args = append(args, host)
	// Use exec directly — ping exits 1 on 100% loss but still writes
	// parseable output to stdout. runCmd discards output on non-zero exit.
	cmd, err := localeSafeCmd(pCtx, "ping", args...) // #nosec G204
	if err != nil {
		return -1, 100, false
	}
	raw, _ := cmd.Output() // ignore exit code intentionally
	return parseSysPingOutput(string(raw))
}

// parseSysPingOutput extracts packet loss and average RTT from `ping`'s
// stdout. Split out from sysPing so the parsing logic — the part that
// actually varies across ping implementations/locales — is unit-testable
// without shelling out to a real ping binary.
func parseSysPingOutput(out string) (ms, lossPct float64, ok bool) {
	if strings.TrimSpace(out) == "" {
		return -1, 100, false
	}
	lossPct = 100 // pessimistic default
	for line := range strings.SplitSeq(out, "\n") {
		// "3 packets transmitted, 3 received, 0% packet loss"
		if strings.Contains(line, "packet loss") {
			for f := range strings.FieldsSeq(line) {
				if before, ok0 := strings.CutSuffix(f, "%"); ok0 {
					// A percentage outside 0..100 (and NaN, which fails both
					// comparisons) is not a loss figure: keep the pessimistic default.
					if v, err := strconv.ParseFloat(before, 64); err == nil && v >= 0 && v <= 100 {
						lossPct = v
					}
				}
			}
		}
		// "rtt min/avg/max/mdev = 0.585/0.660/0.806/0.102 ms"
		if strings.Contains(line, "min/avg/max") {
			if _, after, ok := strings.Cut(line, "="); ok {
				rtts := strings.Split(strings.TrimSpace(after), "/")
				if len(rtts) >= 2 {
					if v, err := strconv.ParseFloat(strings.TrimSpace(rtts[1]), 64); err == nil {
						ms = v
					}
				}
			}
		}
	}
	ok = lossPct < 100
	return
}

// tcpProbe dials host on common ports (53, 80) to check L3 reachability
// without ICMP privileges. Both a successful connection AND a "connection
// refused" response prove the host is reachable — the packet made a round
// trip. Returns (rtt_ms, ok).
func tcpProbe(ctx context.Context, host string) (ms float64, ok bool) {
	for _, port := range []string{"53", "80"} {
		tctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		start := time.Now()
		conn, err := (&net.Dialer{}).DialContext(tctx, "tcp", net.JoinHostPort(host, port))
		cancel()
		rtt := float64(time.Since(start).Milliseconds())
		if conn != nil {
			_ = conn.Close()
			debug.Log(ctx, nqCatNetwork, "TCP probe connected", nqKeyHost, host, nqKeyPort, port, "ms", rtt)
			return rtt, true
		}
		if err != nil && strings.Contains(err.Error(), "connection refused") {
			debug.Log(ctx, nqCatNetwork, "TCP probe refused (reachable)", nqKeyHost, host, nqKeyPort, port, "ms", rtt)
			return rtt, true
		}
		debug.Log(ctx, nqCatNetwork, "TCP probe failed", nqKeyHost, host, nqKeyPort, port, nqKeyErr, err)
	}
	return -1, false
}

func tryOnePing(ctx context.Context, host, srcIP string, privileged bool) (ms, lossPct float64, ok bool) {
	mode := "unprivileged"
	if privileged {
		mode = "privileged"
	}
	debug.Log(ctx, nqCatNetwork, "ping attempt", nqKeyHost, host, nqKeyMode, mode, "src", srcIP)

	// When a source IP is specified (multi-route host), use system ping directly.
	// pro-bing's Source binding is unreliable with privileged raw sockets on some kernels.
	// Also use sysPing for all Linux privileged probes — more reliable than raw ICMP sockets
	// on systems where the kernel's raw socket behaviour is inconsistent (bonds, VMs, containers).
	if privileged && runtime.GOOS == nqOSLinux {
		if ms, loss, ok := sysPing(ctx, host, srcIP); ok || loss == 0 {
			return ms, loss, ok
		}
		// sysPing failed — fall through to pro-bing
	}

	p, err := goping.NewPinger(host)
	if err != nil {
		debug.Log(ctx, nqCatNetwork, "ping new pinger failed", nqKeyHost, host, nqKeyMode, mode, nqKeyErr, err)
		return -1, 100, false
	}
	p.Count = 3
	p.Interval = 300 * time.Millisecond
	p.Timeout = 2000 * time.Millisecond
	p.SetPrivileged(privileged)
	// Bind to source IP when provided — prevents false negatives on hosts
	// with multiple default routes (e.g. bond + WiFi simultaneously).
	// Note: use Source only for privileged raw sockets; unprivileged UDP
	// ping ignores Source on some kernels and may fail to bind.
	if srcIP != "" && privileged {
		p.Source = srcIP
	}

	errCh := make(chan error, 1)
	go func() { errCh <- p.Run() }()

	select {
	case <-ctx.Done():
		p.Stop()
		debug.Log(ctx, nqCatNetwork, "ping cancelled", nqKeyHost, host, nqKeyMode, mode)
		return -1, 100, false
	case err := <-errCh:
		if err != nil {
			debug.Log(ctx, nqCatNetwork, "ping run failed", nqKeyHost, host, nqKeyMode, mode, nqKeyErr, err)
			return -1, 100, false
		}
	}
	stats := p.Statistics()
	if stats.PacketsRecv == 0 {
		debug.Log(ctx, nqCatNetwork, "ping 100% loss", nqKeyHost, host, nqKeyMode, mode, "sent", stats.PacketsSent)
		return -1, 100, false
	}
	avgMs := float64(stats.AvgRtt) / float64(time.Millisecond)
	debug.Log(ctx, nqCatNetwork, "ping ok", nqKeyHost, host, nqKeyMode, mode, "ms", avgMs, "loss_pct", stats.PacketLoss)
	return avgMs, stats.PacketLoss, true
}

type routeInfo struct {
	GatewayIP string
	Iface     string
	SrcIP     string // source IP the kernel would use (from 'ip route get')
}

func detectDefaultGateway(ctx context.Context) routeInfo {
	if runtime.GOOS == nqOSDarwin {
		return detectGatewayDarwin(ctx)
	}
	r := detectGatewayLinux()
	if r.GatewayIP == "" && r.Iface == "" {
		// No IPv4 default route at all: an IPv6-only host. Use the IPv6 default
		// route so the gateway/internet probes measure the path the host
		// actually has, instead of reporting "unreachable" for a missing IPv4 one.
		r = detectGatewayLinuxIPv6()
	}
	// Enrich with the exact source IP via 'ip route get <gw>'
	// This avoids false negatives when multiple default routes exist.
	if r.GatewayIP != "" && !strings.Contains(r.GatewayIP, ":") {
		r.SrcIP = detectRouteSrcIP(ctx, r.GatewayIP)
	}
	return r
}

// parseGatewayLinux finds the default route in /proc/net/route format.
// Gateway field is 4-byte little-endian hex (e.g. "0101A8C0" = 192.168.1.1).
func parseGatewayLinux(r io.Reader) routeInfo {
	scanner := bufio.NewScanner(r)
	scanner.Scan()       // skip header
	var onLink routeInfo // fallback: a default route with no gateway hop
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 || fields[1] != "00000000" {
			continue
		}
		// An on-link default route ("default dev X", gateway 0.0.0.0 — common on
		// point-to-point links, tunnels, and some cloud/DHCP setups) has no
		// gateway hop. Decoding its all-zero gateway field yields "0.0.0.0", and
		// `ping 0.0.0.0` resolves to the LOCAL host (127.0.0.1) — so probing it
		// would report a healthy gateway at ~0 ms while never touching the uplink
		// (a false-OK). Record the interface but leave GatewayIP empty, and keep
		// scanning for a real via-gateway default route, which we prefer.
		if fields[2] == "00000000" {
			if onLink.Iface == "" {
				onLink.Iface = fields[0]
			}
			continue
		}
		b, err := hex.DecodeString(fields[2])
		if err != nil || len(b) != 4 {
			continue
		}
		return routeInfo{
			GatewayIP: net.IP([]byte{b[3], b[2], b[1], b[0]}).String(),
			Iface:     fields[0],
		}
	}
	if err := scanner.Err(); err != nil {
		return onLink
	}
	return onLink
}

func detectGatewayLinux() routeInfo {
	f, err := openFile("/proc/net/route") // #nosec G304
	if err != nil {
		return routeInfo{}
	}
	defer f.Close()
	return parseGatewayLinux(f)
}

func detectGatewayLinuxIPv6() routeInfo {
	f, err := openFile("/proc/net/ipv6_route") // #nosec G304
	if err != nil {
		return routeInfo{}
	}
	defer f.Close()
	return parseIPv6DefaultRoute(f)
}

// parseIPv6DefaultRoute finds the best default route in /proc/net/ipv6_route.
// Columns: dest(32 hex) destplen src srcplen nexthop(32 hex) metric refcnt use
// flags iface. A default route has an all-zero destination and prefix length 0.
// Reject routes and the loopback "unreachable" entry are skipped; among the rest
// the lowest metric wins. A link-local next hop is returned with its zone
// ("fe80::1%eth0") because it is not routable without one.
func parseIPv6DefaultRoute(r io.Reader) routeInfo {
	const zeros = "00000000000000000000000000000000"
	const rtfReject = 0x0200
	scanner := bufio.NewScanner(r)
	var best routeInfo
	bestMetric := uint64(math.MaxUint64)
	for scanner.Scan() {
		f := strings.Fields(scanner.Text())
		if len(f) < 10 || f[0] != zeros || f[1] != "00" || f[9] == "lo" {
			continue
		}
		flags, err := strconv.ParseUint(f[8], 16, 32)
		if err != nil || flags&rtfReject != 0 {
			continue
		}
		metric, err := strconv.ParseUint(f[5], 16, 64)
		if err != nil || metric >= bestMetric {
			continue
		}
		cand := routeInfo{Iface: f[9]}
		if f[4] != zeros {
			b, err := hex.DecodeString(f[4])
			if err != nil || len(b) != 16 {
				continue
			}
			ip := net.IP(b)
			cand.GatewayIP = ip.String()
			if ip.IsLinkLocalUnicast() {
				cand.GatewayIP += "%" + f[9]
			}
		}
		best, bestMetric = cand, metric
	}
	return best
}

// detectRouteSrcIP uses 'ip route get <ip>' to find the exact source address
// the kernel would use. Returns empty string if unavailable (no 'ip' tool).
// Example output: "192.168.1.1 dev bond0 src 192.168.1.147 uid 1000"
func detectRouteSrcIP(ctx context.Context, dest string) string {
	rCtx, cancel := context.WithTimeout(ctx, 1*time.Second)
	defer cancel()
	out, err := guarded(validOperand, "destination", dest, func() (string, error) { return runCmd(rCtx, "ip", "route", "get", dest) })
	if err != nil {
		return ""
	}
	// Parse "src <IP>" from output
	fields := strings.Fields(out)
	for i, f := range fields {
		if f == "src" && i+1 < len(fields) {
			return fields[i+1]
		}
	}
	return ""
}

func detectGatewayDarwin(ctx context.Context) routeInfo {
	cmd, err := localeSafeCmd(ctx, "route", "-n", "get", "default")
	if err != nil {
		return routeInfo{}
	}
	out, err := cmd.Output()
	if err != nil {
		return routeInfo{}
	}
	var info routeInfo
	for line := range strings.SplitSeq(string(out), "\n") {
		line = strings.TrimSpace(line)
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		switch parts[0] {
		case "gateway:":
			info.GatewayIP = parts[1]
		case "interface:":
			info.Iface = parts[1]
		}
	}
	return info
}

// readIfaceSpeed reads the link speed for a network interface.
// On Linux: reads from /sys/class/net/<name>/speed.
// On macOS: parses 'networksetup -getmedia <name>' output.
// Returns 0 when unavailable (loopback, tunnel, wifi with driver quirks).
func readIfaceSpeed(name string) int {
	if runtime.GOOS == nqOSDarwin {
		return readIfaceSpeedDarwin(name)
	}
	data, err := readFile(nqSysClassNet + name + "/speed") // #nosec G304
	if err != nil {
		return 0
	}
	v := strings.TrimSpace(string(data))
	// Speed of -1 or 4294967295 means unknown/not connected
	if v == "-1" || v == "4294967295" || v == "65535" {
		return 0
	}
	speed, err := strconv.Atoi(v)
	if err != nil || speed <= 0 {
		return 0
	}
	return speed
}

// readIfaceSpeedDarwin reads link speed on macOS via networksetup -getmedia.
// Output: "Current: autoselect\nActive: 1000baseT <full-duplex>"
func readIfaceSpeedDarwin(name string) int {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := guarded(validOperand, "interface name", name, func() (string, error) { return runCmd(ctx, "networksetup", "-getmedia", name) })
	if err != nil || out == "" {
		return 0
	}
	// Parse "Active: 1000baseT", "Active: 100baseTX", "Active: autoselect" etc.
	for line := range strings.SplitSeq(out, "\n") {
		if !strings.HasPrefix(line, "Active:") {
			continue
		}
		line = strings.TrimPrefix(line, "Active:")
		line = strings.TrimSpace(line)
		// Extract leading number: "1000baseT" -> 1000, "100baseTX" -> 100, "2500baseT" -> 2500
		for i, ch := range line {
			if ch < '0' || ch > '9' {
				if i > 0 {
					speed, _ := strconv.Atoi(line[:i])
					return speed
				}
				break
			}
		}
	}
	return 0
}

// ifaceUp reports whether the named interface is present and flagged up.
func ifaceUp(ifaces gopsutilnet.InterfaceStatList, name string) bool {
	for _, iface := range ifaces {
		if iface.Name == name {
			return slices.Contains(iface.Flags, "up")
		}
	}
	return false
}

// readUptimeSec returns host uptime from /proc/uptime, 0 when unreadable.
func readUptimeSec() float64 {
	up, err := readFile("/proc/uptime")
	if err != nil {
		return 0
	}
	if f := strings.Fields(string(up)); len(f) > 0 {
		return parseFloat(f[0])
	}
	return 0
}

// readIfaceCarrier reads /sys/class/net/<name>/carrier_changes (link up/down
// transitions since boot) and whether the interface is backed by a physical
// device (a /device symlink exists; bridges, veth, tun and bonds have none).
func readIfaceCarrier(name string) (changes uint64, known, physical bool) {
	if runtime.GOOS == nqOSDarwin {
		return 0, false, false
	}
	if _, err := readLink(nqSysClassNet + name + "/device"); err == nil {
		physical = true
	}
	data, err := readFile(nqSysClassNet + name + "/carrier_changes") // #nosec G304
	if err != nil {
		return 0, false, physical
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, false, physical
	}
	return n, true, physical
}

// readIfaceUSB returns true when the network interface is USB-attached.
// Detected by checking if the sysfs device path passes through a USB bus.
func readIfaceUSB(name string) (bool, string) {
	devPath := nqSysClassNet + name + "/device"
	resolved, err := readLink(devPath)
	if err != nil {
		return false, ""
	}
	// Resolve relative symlink
	if !strings.HasPrefix(resolved, "/") {
		resolved = nqSysClassNet + name + "/" + resolved
	}
	isUSB := strings.Contains(resolved, "/usb") || strings.Contains(resolved, "usb/")

	// Read driver name from driver symlink
	driver := ""
	driverPath := devPath + "/driver"
	driverResolved, err := readLink(driverPath)
	if err == nil {
		driver = filepath.Base(driverResolved)
	}

	return isUSB, driver
}

// darwinUSBInterfaces parses `networksetup -listallhardwareports` to find
// USB-attached network interfaces on macOS. Returns a map of interface name
// → hardware port description (e.g. "en7" → "USB 10/100/1G/2.5G LAN").
func darwinUSBInterfaces(ctx context.Context) map[string]string {
	out, err := runCmd(ctx, "networksetup", "-listallhardwareports")
	if err != nil {
		return nil
	}
	result := make(map[string]string)
	var currentPort, currentDevice string
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(line, "Hardware Port:"); ok {
			currentPort = strings.TrimSpace(after)
			_ = currentDevice // reset intentional — new port starts fresh
			currentDevice = ""
		} else if after, ok := strings.CutPrefix(line, "Device:"); ok {
			currentDevice = strings.TrimSpace(after)
			if currentDevice != "" && currentPort != "" {
				// Flag any interface with "USB" in the port name
				if strings.Contains(strings.ToUpper(currentPort), "USB") {
					result[currentDevice] = currentPort
				}
			}
		}
	}
	return result
}

// collectWiFiInfo returns WiFi details for a wireless interface, or nil for wired.
// Sources (in priority order, no root required):
//  1. /sys/class/net/<iface>/wireless — existence check (is it wireless?)
//  2. /proc/net/wireless — signal dBm, link quality
//  3. nmcli dev wifi list — SSID, signal %, rate, channel (when NM active)
func collectWiFiInfo(iface string) *models.WiFiInfo {
	// Check if this is a wireless interface via sysfs
	if !fileExists(nqSysClassNet + iface + "/wireless") {
		return nil // not wireless
	}

	w := &models.WiFiInfo{}

	// Read driver from uevent
	if data, err := readFile(nqSysClassNet + iface + "/device/uevent"); err == nil { // #nosec G304
		for line := range strings.SplitSeq(string(data), "\n") {
			if after, ok := strings.CutPrefix(line, "DRIVER="); ok {
				w.Driver = after
				break
			}
		}
	}

	// /proc/net/wireless — signal dBm, link quality (no root, always available)
	if data, err := readFile("/proc/net/wireless"); err == nil { // #nosec G304
		for line := range strings.SplitSeq(string(data), "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), iface) {
				continue
			}
			// Format: "wlp4s0: 0000   70.  -30.  -256 ..."
			// fields after split: [iface:, status, link, level, noise, ...]
			fields := strings.Fields(line)
			if len(fields) >= 4 {
				// link quality (e.g. "70.")
				linkStr := strings.TrimSuffix(fields[2], ".")
				if v, err := strconv.Atoi(linkStr); err == nil {
					w.SignalPct = min(
						// /proc/net/wireless uses 0-70 scale
						v*100/70, 100)
				}
				// signal level dBm (e.g. "-30.")
				dbmStr := strings.TrimSuffix(fields[3], ".")
				if v, err := strconv.Atoi(dbmStr); err == nil && v < 0 {
					w.SignalDBm = v
				}
			}
		}
	}

	// nmcli dev wifi list — SSID, rate, channel (requires nmcli, no root)
	collectWiFiNmcli(iface, w)

	// iwconfig — ESSID, bit rate, frequency (no D-Bus, no root, always works)
	collectWiFiIwconfig(iface, w)

	return w
}

// collectWiFiIwconfig parses iwconfig output for ESSID, bit rate, frequency.
// No D-Bus, no root — works in all contexts including sudo.
// Takes priority over nmcli for SSID/rate/freq since it has no session dependency.
func collectWiFiIwconfig(iface string, w *models.WiFiInfo) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := guarded(validIfaceName, "interface name", iface, func() (string, error) { return runCmd(ctx, "iwconfig", iface) })
	if err != nil || strings.TrimSpace(out) == "" {
		return
	}
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)

		// ESSID:"name"
		if _, after, ok := strings.Cut(line, `ESSID:"`); ok {
			rest := after
			if before, _, ok := strings.Cut(rest, `"`); ok {
				if ssid := before; ssid != "off/any" {
					w.SSID = ssid
				}
			}
		}

		// Bit Rate=866.7 Mb/s
		if _, after, ok := strings.Cut(line, "Bit Rate="); ok {
			rest := after
			fields := strings.Fields(rest)
			if len(fields) >= 2 {
				// parse "866.7" — round to int. parseFiniteFloat rejects
				// NaN/Inf/negative before the cast — int(NaN)/int(+Inf) is
				// an implementation-defined garbage value in Go, the same
				// float->int conversion class as the fixed zfs.go
				// parseZFSCount bug (#727).
				if v, ok := parseFiniteFloat(fields[0]); ok {
					w.RateMbps = int(v)
				}
			}
		}

		// Frequency:5.32 GHz  or  Frequency:2.437 GHz
		if _, after, ok := strings.Cut(line, "Frequency:"); ok {
			rest := after
			fields := strings.Fields(rest)
			if len(fields) >= 2 {
				if v, ok := parseFiniteFloat(fields[0]); ok {
					w.FreqGHz = v
					if v < 3.0 {
						w.Band = "2.4GHz"
					} else if v < 6.0 {
						w.Band = "5GHz"
					} else {
						w.Band = "6GHz"
					}
				}
			}
		}

		// Access Point: 7C:7D:21:86:E7:A5
		if _, after, ok := strings.Cut(line, "Access Point: "); ok {
			ap := strings.TrimSpace(after)
			fields := strings.Fields(ap)
			if len(fields) > 0 && fields[0] != "Not-Associated" {
				w.BSSID = fields[0]
			}
		}

		// Signal level=-30 dBm (also in /proc/net/wireless but this is cleaner)
		if _, after, ok := strings.Cut(line, "Signal level="); ok {
			rest := after
			fields := strings.Fields(rest)
			if len(fields) >= 1 {
				if v, err := strconv.Atoi(fields[0]); err == nil && v < 0 {
					w.SignalDBm = v
				}
			}
		}
	}
}

// collectWiFiNmcli enriches WiFiInfo with data from nmcli.
func collectWiFiNmcli(iface string, w *models.WiFiInfo) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// Don't filter by ifname — nmcli may not have D-Bus session under sudo.
	// Scan all APs and find the active one.
	out, err := runCmd(ctx, "nmcli", "-t",
		"-f", "ACTIVE,SSID,SIGNAL,RATE,CHAN,BSSID",
		"dev", "wifi", "list")
	if err != nil || strings.TrimSpace(out) == "" {
		// Fallback: try with ifname (works for user sessions)
		out, err = runCmd(ctx, "nmcli", "-t",
			"-f", "ACTIVE,SSID,SIGNAL,RATE,CHAN,BSSID",
			"dev", "wifi", "list", "ifname", iface)
		if err != nil {
			return
		}
	}
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		if !strings.HasPrefix(line, "yes:") {
			continue
		}
		// Format: yes:SSID:signal:rate:chan:bssid
		// BSSID contains escaped colons (7C\:7D\:...) — don't split naively.
		// Strategy: split into first 5 fields, rest is BSSID.
		parts := strings.SplitN(line, ":", 6)
		if len(parts) < 5 {
			continue
		}
		w.SSID = parts[1]
		if v, err := strconv.Atoi(parts[2]); err == nil {
			w.SignalPct = v
		}
		// rate: "270 Mbit/s" → 270
		rateStr := strings.Fields(parts[3])
		if len(rateStr) > 0 {
			if v, err := strconv.Atoi(rateStr[0]); err == nil {
				w.RateMbps = v
			}
		}
		if v, err := strconv.Atoi(parts[4]); err == nil {
			w.Channel = v
			if v <= 14 {
				w.Band = "2.4GHz"
			} else {
				w.Band = "5GHz"
			}
		}
		if len(parts) > 5 {
			w.BSSID = strings.ReplaceAll(parts[5], "\\:", ":")
		}
		break
	}
}
