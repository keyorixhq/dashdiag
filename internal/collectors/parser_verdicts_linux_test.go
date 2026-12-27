//go:build linux

package collectors

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

func manyAddrs(n int) string {
	addrs := make([]string, n)
	for k := range addrs {
		addrs[k] = fmt.Sprintf("10.%d.%d.%d", k%250, k/250, k%200)
	}
	return strings.Join(addrs, ", ")
}

// S9: a named stateful object (counter, quota, ...) holds attribute lines such
// as "packets 0 bytes 0"; they are not filtering rules, so a ruleset with only
// such objects is not an active firewall.
func TestParseNFTRulesetNamedObjectsAreNotRules(t *testing.T) {
	objects := map[string]string{
		"counter":        "counter c {\n\t\tpackets 0 bytes 0\n\t}\n",
		"quota":          "quota q {\n\t\t25 mbytes\n\t\tused 0 bytes\n\t}\n",
		"limit":          "limit l {\n\t\trate 10/second\n\t}\n",
		"ct helper":      "ct helper ftp-std {\n\t\ttype \"ftp\" protocol tcp\n\t\tl3proto inet\n\t}\n",
		"ct timeout":     "ct timeout tm {\n\t\tprotocol tcp\n\t\tl3proto ip\n\t\tpolicy = { established : 100 }\n\t}\n",
		"ct expectation": "ct expectation ex {\n\t\tprotocol tcp\n\t\tdport 1234\n\t\ttimeout 1m\n\t\tsize 12\n\t}\n",
		"secmark":        "secmark sm {\n\t\t\"system_u:object_r:ssh_server_packet_t:s0\"\n\t}\n",
		"synproxy":       "synproxy sp {\n\t\tmss 1460\n\t\twscale 7\n\t\ttimestamp sack-perm\n\t}\n",
	}
	for name, obj := range objects {
		t.Run(name+" alone", func(t *testing.T) {
			info := &models.FirewallInfo{}
			parseNFTRuleset("table inet t {\n\t"+obj+"}\n", info)
			if info.Active || info.TotalRules != 0 {
				t.Fatalf("Active=%v rules=%d for a table with only a %s object", info.Active, info.TotalRules, name)
			}
		})
		t.Run(name+" beside a rule", func(t *testing.T) {
			info := &models.FirewallInfo{}
			parseNFTRuleset("table inet t {\n\t"+obj+"\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t\ttcp dport 22 accept\n\t}\n}\n", info)
			if !info.Active || info.TotalRules != 1 {
				t.Fatalf("Active=%v rules=%d, want true 1 (the rule after the %s object must still count)", info.Active, info.TotalRules, name)
			}
		})
	}
}

// A rule that merely starts with counter/limit/quota is still a rule.
func TestParseNFTRulesetRuleStartingWithObjectWord(t *testing.T) {
	info := &models.FirewallInfo{}
	parseNFTRuleset("table inet t {\n\tchain c {\n\t\tcounter packets 0 bytes 0 accept\n\t\tlimit rate over 10/second drop\n\t\tquota over 1 mbytes drop\n\t}\n}\n", info)
	if !info.Active || info.TotalRules != 3 {
		t.Fatalf("Active=%v rules=%d, want true 3", info.Active, info.TotalRules)
	}
}

// S10: one rule listing thousands of addresses is a line over 64 KiB. The rest
// of the listing must still be read.
func TestParseNFTRulesetLineOver64KiB(t *testing.T) {
	long := "\t\tip saddr { " + manyAddrs(5000) + " } drop\n"
	if len(long) <= 64*1024 {
		t.Fatalf("test line is only %d bytes", len(long))
	}
	info := &models.FirewallInfo{}
	parseNFTRuleset("table inet f {\n\tchain pre {\n"+long+"\t}\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\ttcp dport 22 accept\n\t}\n}\n", info)
	if !info.Active || info.TotalRules != 2 || !info.DefaultDrop || len(info.Chains) != 2 {
		t.Fatalf("Active=%v rules=%d DefaultDrop=%v chains=%d, want true 2 true 2", info.Active, info.TotalRules, info.DefaultDrop, len(info.Chains))
	}
}

func TestParseIPTListLineOver64KiB(t *testing.T) {
	long := "ACCEPT     all  --  0.0.0.0/0  0.0.0.0/0  match-set " + strings.Repeat("x", 70*1024) + "\n"
	info := &models.FirewallInfo{}
	parseIPTList("Chain INPUT (policy ACCEPT)\ntarget     prot opt source destination\n"+long+"Chain FORWARD (policy DROP)\ntarget     prot opt source destination\n", info)
	if !info.Active || info.TotalRules != 1 || len(info.Chains) != 2 {
		t.Fatalf("Active=%v rules=%d chains=%d, want true 1 2", info.Active, info.TotalRules, len(info.Chains))
	}
}

func TestParseVLANConfigLineOver64KiB(t *testing.T) {
	in := "VLAN Dev name\t | VLAN ID\nName-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD\neth0.5  | 5  | eth0\n" +
		"eth0.6  | 6  | eth0" + strings.Repeat(" ", 70*1024) + "\neth0.7  | 7  | eth0\n"
	got := parseVLANConfig(in)
	if len(got) != 3 || got[2].Name != "eth0.7" || got[2].VLANID != 7 {
		t.Fatalf("got %+v, want eth0.5, eth0.6, eth0.7", got)
	}
}

// S11: only the real column header is skipped; rules that jump to a chain
// whose name starts with "target" or "num" are rules.
func TestParseIPTListHeaderOnlyIsSkipped(t *testing.T) {
	cases := []struct {
		name, in string
		rules    int
	}{
		{"chains named num and target", "Chain INPUT (policy ACCEPT)\ntarget     prot opt source               destination\nnumblock   all  --  0.0.0.0/0  0.0.0.0/0\ntargeted   all  --  0.0.0.0/0  0.0.0.0/0\n", 2},
		{"with line numbers", "Chain INPUT (policy ACCEPT)\nnum  target     prot opt source               destination\n1    numblock   all  --  0.0.0.0/0  0.0.0.0/0\n2    targeted   all  --  0.0.0.0/0  0.0.0.0/0\n", 2},
		{"chain called num", "Chain INPUT (policy ACCEPT)\ntarget     prot opt source               destination\nnum        all  --  0.0.0.0/0  0.0.0.0/0\n", 1},
		{"chain called target", "Chain INPUT (policy ACCEPT)\ntarget     prot opt source               destination\ntarget     all  --  0.0.0.0/0  0.0.0.0/0\n", 1},
		{"headers only", "Chain INPUT (policy ACCEPT)\ntarget     prot opt source               destination\n\nChain FORWARD (policy ACCEPT)\nnum  target     prot opt source               destination\n", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			info := &models.FirewallInfo{}
			parseIPTList(c.in, info)
			if info.TotalRules != c.rules || info.Active != (c.rules > 0) {
				t.Fatalf("rules=%d Active=%v, want %d %v", info.TotalRules, info.Active, c.rules, c.rules > 0)
			}
		})
	}
}

// S12: only the real header lines of /proc/net/vlan/config are skipped.
func TestParseVLANConfigHeaderOnlyIsSkipped(t *testing.T) {
	in := "VLAN Dev name\t | VLAN ID\nName-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD\n" +
		"Name5          | 5  | eth0\neth0.6         | 6  | eth0\n---|---|---\n"
	got := parseVLANConfig(in)
	if len(got) != 2 || got[0].Name != "Name5" || got[0].VLANID != 5 || got[0].Parent != "eth0" || got[1].Name != "eth0.6" {
		t.Fatalf("got %+v, want Name5 and eth0.6", got)
	}
}

// S14: a loss percentage outside 0..100, NaN or Inf is not parsed; the
// pessimistic default (100, not ok) stays.
func TestParseSysPingOutputLossOutOfRange(t *testing.T) {
	for _, loss := range []string{"-1", "101", "1e3", "NaN", "Inf", "-Inf"} {
		_, got, ok := parseSysPingOutput("3 packets transmitted, 3 received, " + loss + "% packet loss\nrtt min/avg/max/mdev = 1/2/3/0 ms\n")
		if got != 100 || ok {
			t.Errorf("loss %s%%: lossPct=%v ok=%v, want 100 false", loss, got, ok)
		}
	}
	for loss, want := range map[string]float64{"0": 0, "33.3": 33.3, "99": 99} {
		_, got, ok := parseSysPingOutput("3 packets transmitted, 3 received, " + loss + "% packet loss\nrtt min/avg/max/mdev = 1/2/3/0 ms\n")
		if got != want || !ok {
			t.Errorf("loss %s%%: lossPct=%v ok=%v, want %v true", loss, got, ok, want)
		}
	}
}

// scanAllZypper: a needed security row whose summary says "no patch" is still a
// pending security patch, not zypper's own "no patches needed" message.
func TestScanAllZypperRowTextIsNotAMessage(t *testing.T) {
	table := "Repository | Patch Name | Category | Severity | Interactive | Status | Since | Summary\n" +
		"SLE-Module | SUSE-2024-9 | security | important | --- | needed | 2024-01-01 | fix; no patch for the old kernel\n"
	fake := fakeRunSource{run: func(_ string, _ []string) source.Result {
		return source.Result{Stdout: []byte(table), ExitCode: 100}
	}}
	defer SetSource(SetSource(fake))

	res := scanAllZypper(context.Background())
	if res.ScanFailed || len(res.Important) != 1 || strings.Contains(res.StatusReason, "up to date") {
		t.Fatalf("ScanFailed=%v important=%d reason=%q, want the one pending patch", res.ScanFailed, len(res.Important), res.StatusReason)
	}
}
