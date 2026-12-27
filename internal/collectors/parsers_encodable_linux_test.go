//go:build linux

package collectors

import (
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// FuzzParsersEncodableRepeatable: parsers no target called directly. Results are finite,
// encodable, repeatable, not longer than the input, and ranges are ordered.
func FuzzParsersEncodableRepeatable(f *testing.F) {
	seeds := []string{
		"NAME SIZE ALLOC FREE CKPOINT EXPANDSZ FRAG CAP DEDUP HEALTH ALTROOT\ntank\t10G\t1G\t9G\t-\t-\t0%\t10%\t1.00x\tONLINE\t-\n",
		"STAT curr_connections 10\r\nSTAT limit_maxbytes 67108864\r\nEND\r\n",
		"# Memory\r\nused_memory:1024\r\nmaxmemory:0\r\nrole:master\r\n",
		"10|100|0|f|3.5",
		"{\"Controllers\":[{\"Command Status\":{\"Status\":\"Success\"},\"Response Data\":{\"VD LIST\":[{\"DG/VD\":\"0/0\",\"State\":\"Dgrd\"}]}}]}",
		"Smart Array P440ar in Slot 0 (Embedded)\n   Controller Status: OK\n   Cache Status: OK\n",
		"processor\t: 0\nmodel name\t: X\ncpu MHz\t\t: 2100.000\ncache size\t: 1024 KB\n",
		"HugePages_Total:      10\nHugePages_Free:        2\nHugepagesize:       2048 kB\n",
		"0-3,8,10-11", "1024-65535", "Startup finished in 2.5s (kernel) + 10.1s (userspace) = 12.6s",
		"scan: scrub repaired 0B in 0 days 00:10:00 with 0 errors on Sun Dec  6 00:34:01 2026",
		"\tsda  ONLINE  0  3  1.2K", "12.5 GiB",
	}
	for i, s := range seeds {
		f.Add(uint8(i), s)
	}
	f.Fuzz(func(t *testing.T, sel uint8, s string) {
		if len(s) > 1<<16 {
			t.Skip()
		}
		fin := func(n string, v float64) {
			if math.IsNaN(v) || math.IsInf(v, 0) {
				t.Fatalf("%s: %v for %q", n, v, s)
			}
		}
		lines := strings.Count(s, "\n") + 1
		run := func() any {
			switch sel % 24 {
			case 0:
				return parseZpoolList(s)
			case 1:
				return parseMemcachedStats(s)
			case 2:
				return parseRedisInfo(s)
			case 3:
				i := &models.PostgresInfo{}
				parsePostgresRow(s, i)
				return i
			case 4:
				c, n, ok := parseStorcli(s)
				if n < 0 {
					t.Fatalf("storcli raw count %d", n)
				}
				_ = ok
				return c
			case 5:
				return parseSsacli(s)
			case 6:
				i := parseProcCPUInfo(s)
				_ = i
				return nil
			case 7:
				return parseHugePagesMeminfo(s)
			case 8:
				l := parseCPUList(s)
				if len(l) > 1<<20 {
					t.Fatalf("cpu list of %d from %d bytes", len(l), len(s))
				}
				if n := parseCPURangeCount(s); n < 0 {
					t.Fatalf("cpu range count %d for %q", n, s)
				}
				return nil
			case 9:
				if lo, hi, ok := parsePortRange(s); ok && (lo > hi || lo < 0 || hi > 65535) {
					t.Fatalf("port range %d-%d for %q", lo, hi, s)
				}
				if lo, hi, ok := parseNFTRange(s); ok && lo > hi {
					t.Fatalf("nft range %d-%d for %q", lo, hi, s)
				}
				return nil
			case 10:
				fin("analyze", parseAnalyzeTime(s))
				fin("blame", parseBlameTime(s))
				return nil
			case 11:
				_ = parseZFSScrubAge(s)
				_ = parseScrubAge(s)
				if n := parseScrubErrors(s); n < 0 {
					t.Fatalf("scrub errors %d for %q", n, s)
				}
				return nil
			case 12:
				if r, w, c, ok := parseZFSVdevErrorLine(s); ok && (r < 0 || w < 0 || c < 0) {
					t.Fatalf("vdev errors %d %d %d for %q", r, w, c, s)
				}
				return nil
			case 13:
				fin("kvm bytes", kvmParseBytes(s))
				return nil
			case 14:
				return parseMultipathShow(s)
			case 15:
				return parseSnapperPlain(s, &models.SnapperInfo{})
			case 16:
				if ss := parseSSSockets(s); len(ss) > lines {
					t.Fatalf("%d sockets from %d lines", len(ss), lines)
				}
				return nil
			case 17:
				i := &models.MongoDBInfo{}
				parseMongoEval(s, i)
				return i
			case 18:
				e, n := parseDockerEvents([]byte(s))
				if n < 0 || len(e) > lines {
					t.Fatalf("docker events %d oom %d from %d lines", len(e), n, lines)
				}
				return e
			case 19:
				return parseSessions(s)
			case 20:
				return parseDRBDProc(strings.NewReader(s))
			case 21:
				i := &models.CloudInitInfo{}
				parseCloudInitText(s, i)
				return i
			case 22:
				a, tot := 0, 0
				tot, a, ok := parseMDArrayCounts(s)
				if ok && (tot < 0 || a < 0) {
					t.Fatalf("md counts %d/%d for %q", a, tot, s)
				}
				if n := parseConfiguredVotes(s); n < 0 {
					t.Fatalf("votes %d for %q", n, s)
				}
				if e, tt := parseQuorumVotes(s); e < 0 || tt < 0 {
					t.Fatalf("quorum %d %d for %q", e, tt, s)
				}
				return nil
			}
			return parseSarLoadLine(s, "2026-12-27")
		}
		a, err := json.Marshal(run())
		if err != nil {
			t.Fatalf("parser %d not JSON-encodable: %v for %q", sel%24, err, s)
		}
		if b, _ := json.Marshal(run()); string(a) != string(b) {
			t.Fatalf("parser %d not repeatable: %s vs %s", sel%24, a, b)
		}
	})
}
