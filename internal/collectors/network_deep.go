package collectors

import (
	"context"
	"math"
	"strconv"
	"strings"
	"time"

	goping "github.com/prometheus-community/pro-bing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

type NetworkDeepCollector struct{}

func NewNetworkDeepCollector() *NetworkDeepCollector { return &NetworkDeepCollector{} }

// Name matches NetworkCollector's — same "Network" section, just enriched with
// deep-only fields. A distinct name here would silently break render's
// insight/inline-data lookup (both keyed on Result.Name), the exact
// "qualified-check rollup" false-OK class documented elsewhere in this codebase.
func (c *NetworkDeepCollector) Name() string           { return "Network" }
func (c *NetworkDeepCollector) Timeout() time.Duration { return 30 * time.Second }

func (c *NetworkDeepCollector) Collect(ctx context.Context) (any, error) {
	base := &NetworkCollector{}
	raw, err := base.Collect(ctx)
	if err != nil {
		return &models.NetworkInfo{}, err
	}
	info := raw.(*models.NetworkInfo)

	// 20-sample jitter against gateway. Routed through the source cache so the
	// measured value replays from the bundle instead of re-pinging — consistent
	// with the other live network probes (the gateway IP is deterministic on
	// replay, derived from captured route reads).
	if info.GatewayPingMs > 0 {
		if gw := detectDefaultGateway(ctx); gw.GatewayIP != "" {
			var jitter float64
			_ = cachedJSON("net/jitter", func() (any, error) {
				return measureJitter(ctx, gw.GatewayIP, 20), nil
			}, &jitter)
			info.JitterMs = jitter
		}
	}

	// TCP kernel counters from /proc/net/netstat and /proc/net/sockstat
	parseTCPCounters(info)
	parseTCPSegments(info)

	return info, nil
}

func measureJitter(ctx context.Context, host string, samples int) float64 {
	var rtts []float64
	for range samples {
		if ctx.Err() != nil {
			break
		}
		if ms := singlePingRTT(ctx, host); ms >= 0 {
			rtts = append(rtts, ms)
		}
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(sampleGap(50 * time.Millisecond)):
		}
	}
	return jitterStddev(rtts)
}

func singlePingRTT(ctx context.Context, host string) float64 {
	for _, privileged := range []bool{true, false} {
		p, err := goping.NewPinger(host)
		if err != nil {
			continue
		}
		p.Count = 1
		p.Timeout = 500 * time.Millisecond
		p.SetPrivileged(privileged)

		errCh := make(chan error, 1)
		go func() { errCh <- p.Run() }()

		select {
		case <-ctx.Done():
			p.Stop()
			return -1
		case err := <-errCh:
			if err != nil {
				continue
			}
		}
		stats := p.Statistics()
		if stats.PacketsRecv > 0 {
			return float64(stats.AvgRtt) / float64(time.Millisecond)
		}
	}
	return -1
}

func jitterStddev(values []float64) float64 {
	n := len(values)
	if n < 2 {
		return 0
	}
	sum := 0.0
	for _, v := range values {
		sum += v
	}
	mean := sum / float64(n)
	sq := 0.0
	for _, v := range values {
		d := v - mean
		sq += d * d
	}
	return math.Sqrt(sq / float64(n))
}

// parseTCPCounters reads TCP statistics from /proc/net/netstat and /proc/net/sockstat.
// TcpExt counters (SynRetrans/ListenOverflows/RetransFail) are cumulative since boot,
// so a single old spike on a long-uptime host inflates them — the heuristics layer
// rate-normalizes them against UptimeSec rather than reading the raw total as "now".
// TimeWait (sockstat) is a live snapshot, not cumulative.
func parseTCPCounters(info *models.NetworkInfo) {
	// /proc/net/sockstat: current socket counts including TIME_WAIT. A read
	// failure must not read the same as "0 TIME_WAIT sockets" — TimeWaitLevel(0)
	// returns "" (no insight at all), so an unset SockstatUnreadable here would
	// silently pass a host whose churn was never actually measured.
	if data, err := readFile("/proc/net/sockstat"); err != nil {
		info.SockstatUnreadable = true
	} else {
		for line := range strings.SplitSeq(string(data), "\n") {
			if strings.HasPrefix(line, "TCP:") {
				fields := strings.Fields(line)
				// Format: "TCP: inuse N orphan N tw N alloc N mem N"
				for i, f := range fields {
					if f == "tw" && i+1 < len(fields) {
						if n, err := strconv.Atoi(fields[i+1]); err == nil {
							info.TimeWaitCount = n
						}
					}
					if f == "inuse" && i+1 < len(fields) {
						if n, err := strconv.Atoi(fields[i+1]); err == nil {
							info.TCPInUse = n
						}
					}
				}
			}
		}
	}

	// /proc/net/netstat: TcpExt counters — two rows: header then values. Same
	// silent-zero risk as above: DeepTCPCounterLevel floors out at 0 and returns
	// "" for all three counters, so a read failure here produces zero insights,
	// identical to a genuinely quiet host.
	data, err := readFile("/proc/net/netstat")
	if err != nil {
		info.NetstatUnreadable = true
		return
	}
	lines := strings.Split(string(data), "\n")
	foundTCPExt := false
	for i := 0; i+1 < len(lines); i++ {
		if !strings.HasPrefix(lines[i], "TcpExt:") {
			continue
		}
		headers := strings.Fields(lines[i])
		values := strings.Fields(lines[i+1])
		if len(headers) != len(values) {
			continue
		}
		idx := make(map[string]int, len(headers))
		for j, h := range headers {
			idx[h] = j
		}
		get := func(name string) int {
			j, ok := idx[name]
			if !ok || j >= len(values) {
				return 0
			}
			n, _ := strconv.Atoi(values[j])
			return n
		}
		info.SynRetransCount = get("TCPSynRetrans")
		info.ListenOverflows = get("ListenOverflows")
		info.RetransFailCount = get("TCPRetransFail")
		foundTCPExt = true
		break
	}
	if !foundTCPExt {
		// The file read succeeded but no well-formed "TcpExt:" header+value pair
		// was found — a malformed/truncated read, same silent-zero risk as the
		// file-read failure above.
		info.NetstatUnreadable = true
	}

	// /proc/uptime — first field is seconds since boot; lets the heuristics turn the
	// cumulative TcpExt counters above into a per-hour rate instead of a raw total.
	if up, err := readFile("/proc/uptime"); err == nil {
		if f := strings.Fields(string(up)); len(f) > 0 {
			info.UptimeSec = parseFloat(f[0])
		}
	}

	// net.ipv4.ip_local_port_range: "low high"; a narrow range caps outbound
	// connections regardless of socket buffers.
	if pr, err := readFile("/proc/sys/net/ipv4/ip_local_port_range"); err == nil {
		if f := strings.Fields(string(pr)); len(f) == 2 {
			lo, e1 := strconv.Atoi(f[0])
			hi, e2 := strconv.Atoi(f[1])
			if e1 == nil && e2 == nil && hi >= lo {
				info.EphemeralPortLow, info.EphemeralPortHigh = lo, hi
			}
		}
	}

	// /proc/sys/net/netfilter/nf_conntrack_{count,max} — optional, needs nf_conntrack module
	countData, err1 := readFile("/proc/sys/net/netfilter/nf_conntrack_count")
	maxData, err2 := readFile("/proc/sys/net/netfilter/nf_conntrack_max")
	if err1 == nil && err2 == nil {
		count, _ := strconv.Atoi(strings.TrimSpace(string(countData)))
		maxConn, _ := strconv.Atoi(strings.TrimSpace(string(maxData)))
		if maxConn > 0 {
			info.ConntrackMax = maxConn
			info.ConntrackUsedPct = float64(count) / float64(maxConn) * 100
		}
	}
}

// parseTCPSegments reads the TCP segment totals from /proc/net/snmp (Tcp: OutSegs,
// RetransSegs). Their ratio is the retransmission rate: sustained packet loss
// (netem, a flaky link) raises it long before any ping check notices, and the
// TcpExt SYN counters above only cover connection setup. Left at zero when the
// file or the columns are missing, which the heuristic reads as "not measured".
func parseTCPSegments(info *models.NetworkInfo) {
	data, err := readFile("/proc/net/snmp")
	if err != nil {
		return
	}
	lines := strings.Split(string(data), "\n")
	for i := 0; i+1 < len(lines); i++ {
		if !strings.HasPrefix(lines[i], "Tcp:") || !strings.HasPrefix(lines[i+1], "Tcp:") {
			continue
		}
		headers, values := strings.Fields(lines[i]), strings.Fields(lines[i+1])
		if len(headers) != len(values) {
			continue
		}
		for j, h := range headers {
			n, err := strconv.ParseInt(values[j], 10, 64)
			if err != nil {
				continue
			}
			switch h {
			case "OutSegs":
				info.TCPOutSegs = n
			case "RetransSegs":
				info.TCPRetransSegs = n
			}
		}
		return
	}
}
