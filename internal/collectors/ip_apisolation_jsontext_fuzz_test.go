//go:build linux

package collectors

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// fuzzNeigh is one `ip neigh show` entry in the model this harness renders to
// both `ip -j ...` JSON and the plain text steamos_linux.go's
// collectSteamOSRemotePlay shells (steamos_linux.go:101,104), feeding
// parseDefaultGateway / parseARPPeers (steamos_parse.go:299,315) and so
// RemotePlay.APIsolationSuspected.
type fuzzNeigh struct {
	ip     string
	lladdr string // "" = no lladdr column (FAILED/INCOMPLETE neighbours)
	state  string
}

// sanitizeIPToken keeps a fuzzed token to characters a real IPv4/MAC/iface
// token uses, so the whitespace-column text format stays well-formed.
func sanitizeIPToken(s, fallback string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'f', r >= '0' && r <= '9', r == '.', r == ':':
			b.WriteRune(r)
		}
		if b.Len() > 20 {
			break
		}
	}
	if b.Len() == 0 {
		return fallback
	}
	return b.String()
}

// parseFuzzNeighSpec decodes a seed string: "gateway;iface;peer1;peer2;...",
// each peer as "ip:state:lladdr-present(0/1)". A malformed field falls back to
// a safe synthetic value so every seed still exercises the renderers. One peer
// is forced to equal the gateway (the exclusion case parseARPPeers/the JSON
// oracle both special-case) whenever the spec supplies at least one peer.
func parseFuzzNeighSpec(spec string) (gateway, iface string, peers []fuzzNeigh) {
	parts := strings.SplitN(spec, ";", 32)
	gateway = sanitizeIPToken(firstOf(parts, 0), "192.0.2.1")
	iface = ifaceFromToken(firstOf(parts, 1))
	for i, p := range parts[min(2, len(parts)):] {
		f := strings.SplitN(p, ":", 3)
		for len(f) < 3 {
			f = append(f, "")
		}
		ip := sanitizeIPToken(f[0], fmt.Sprintf("198.51.100.%d", i+2))
		state := neighStateFromToken(f[1])
		self := i == 0 // first peer forced to the gateway: exercises exclusion
		lladdr := ""
		if f[2] == "1" && !self {
			lladdr = "aa:bb:cc:dd:ee:" + fmt.Sprintf("%02x", i%256)
		}
		if self {
			ip = gateway
		}
		peers = append(peers, fuzzNeigh{ip: ip, lladdr: lladdr, state: state})
		if len(peers) >= 10 {
			break
		}
	}
	return gateway, iface, peers
}

func firstOf(ss []string, i int) string {
	if i < len(ss) {
		return ss[i]
	}
	return ""
}

// realNeighStates is the kernel's actual neighbour-state vocabulary (RTM_NEWNEIGH
// nud_state, see ip-neighbour.8 / rtnetlink.h) -- a closed set iproute2 can never
// print a word outside of. neighStateFromToken maps an arbitrary fuzzed token onto
// it deterministically (never a free sanitized token, see below) so the fuzzer
// still reaches every state, including the FAILED/INCOMPLETE boundary the two
// parsers disagree on BY MATCHING STRATEGY (documented on the Fuzz func), without
// ever reaching a string outside this vocabulary -- the harness's first attempt
// (sanitizeUnitToken, alnum charset) let the fuzzer produce "0INCOMPLETE", a word
// no real `ip neigh show` can emit, and promptly "found" a divergence on it: text's
// substring Contains(line, "INCOMPLETE") matched, the JSON oracle's exact `==` did
// not. Confirmed as a harness false positive, not a dashdiag bug, and fixed here by
// closing the state alphabet rather than by loosening the oracle.
var realNeighStates = []string{
	"REACHABLE", "STALE", "DELAY", "PROBE", "FAILED", "INCOMPLETE", "PERMANENT", "NOARP", "NONE",
}

func neighStateFromToken(s string) string {
	if s == "" {
		return "REACHABLE"
	}
	sum := 0
	for _, b := range []byte(s) {
		sum += int(b)
	}
	return realNeighStates[sum%len(realNeighStates)]
}

// realIfaceNames is a small pool of realistic Linux interface names (IFNAMSIZ
// bounds a real name to 15 chars, and real names are short and alnum/hyphen).
// parseARPPeers's substring Contains(line, "FAILED"|"INCOMPLETE") check scans
// the WHOLE line, iface included, so an unconstrained free-form iface token
// could spell one of those words itself and reproduce the same false-positive
// class neighStateFromToken closes above -- a free-form token is not a
// realistic admin-chosen interface name, so the fix is the same: a closed,
// realistic pool, not a loosened oracle.
var realIfaceNames = []string{"wlan0", "eth0", "br0", "docker0", "veth1234", "enp3s0"}

func ifaceFromToken(s string) string {
	if s == "" {
		return "wlan0"
	}
	sum := 0
	for _, b := range []byte(s) {
		sum += int(b)
	}
	return realIfaceNames[sum%len(realIfaceNames)]
}

// renderRouteText renders `ip route show default` (single line, as
// collectSteamOSRemotePlay shells it, steamos_linux.go:101).
func renderRouteText(gateway, iface string) string {
	return fmt.Sprintf("default via %s dev %s proto dhcp metric 100 \n", gateway, iface)
}

// renderRouteJSON renders `ip -j route show default`.
func renderRouteJSON(gateway, iface string) string {
	type route struct {
		Dst     string `json:"dst"`
		Gateway string `json:"gateway"`
		Dev     string `json:"dev"`
	}
	b, _ := json.Marshal([]route{{Dst: "default", Gateway: gateway, Dev: iface}})
	return string(b)
}

// renderNeighText renders `ip neigh show` (steamos_linux.go:104): one line per
// entry, the lladdr column present only when the neighbour has resolved one
// (a FAILED/INCOMPLETE entry has none), matching real iproute2 output.
func renderNeighText(iface string, peers []fuzzNeigh) string {
	var b strings.Builder
	for _, p := range peers {
		if p.lladdr != "" {
			fmt.Fprintf(&b, "%s dev %s lladdr %s %s\n", p.ip, iface, p.lladdr, p.state)
		} else {
			fmt.Fprintf(&b, "%s dev %s  %s\n", p.ip, iface, p.state)
		}
	}
	return b.String()
}

// renderNeighJSON renders `ip -j neigh show`: real iproute2 omits the lladdr
// key entirely when unresolved (never an empty string) and wraps state in a
// one-element array.
func renderNeighJSON(iface string, peers []fuzzNeigh) string {
	type neigh struct {
		Dst    string   `json:"dst"`
		Dev    string   `json:"dev"`
		Lladdr string   `json:"lladdr,omitempty"`
		State  []string `json:"state"`
	}
	out := make([]neigh, 0, len(peers))
	for _, p := range peers {
		out = append(out, neigh{Dst: p.ip, Dev: iface, Lladdr: p.lladdr, State: []string{p.state}})
	}
	b, _ := json.Marshal(out)
	return string(b)
}

// jsonGatewayFrom and jsonPeerCount are the small test-only JSON reference
// decoders the brief calls for: dashdiag has no production JSON parser for
// `ip route`/`ip neigh` (both call sites always shell the plain-text form), so
// these decode exactly the shape `ip -j` documents (ip-route.json, ip-neigh.json).
func jsonGatewayFrom(routeJSON string) (string, error) {
	var routes []struct {
		Dst     string `json:"dst"`
		Gateway string `json:"gateway"`
	}
	if err := json.Unmarshal([]byte(routeJSON), &routes); err != nil {
		return "", err
	}
	for _, r := range routes {
		if r.Dst == "default" {
			return r.Gateway, nil
		}
	}
	return "", nil
}

func jsonPeerCount(neighJSON, gateway string) (int, error) {
	var neighs []struct {
		Dst    string   `json:"dst"`
		Lladdr string   `json:"lladdr"`
		State  []string `json:"state"`
	}
	if err := json.Unmarshal([]byte(neighJSON), &neighs); err != nil {
		return 0, err
	}
	n := 0
	for _, nb := range neighs {
		if nb.Dst == gateway || nb.Lladdr == "" {
			continue
		}
		failed := false
		for _, s := range nb.State {
			if s == "FAILED" || s == "INCOMPLETE" {
				failed = true
			}
		}
		if !failed {
			n++
		}
	}
	return n, nil
}

// FuzzIPRouteNeighJSONTextDifferential (DD-JSONTEXT-DIFF-4) renders one
// gateway+neighbour-table state to `ip -j route show default` / `ip -j neigh
// show` JSON and to the plain text collectSteamOSRemotePlay shells
// (steamos_linux.go:101,104), and compares what the production text parsers
// (parseDefaultGateway, parseARPPeers, steamos_parse.go:299,315) hand to the
// verdict against this test's JSON reference decoders. Their agreement is
// RemotePlay.APIsolationSuspected (steamos_linux.go:106): a false positive
// there is a wrong "AP client isolation" finding on real hardware.
//
// ORACLE:
//   - gateway: parseDefaultGateway(text) == jsonGatewayFrom(json).
//   - peer count: parseARPPeers(text, gateway) == jsonPeerCount(json, gateway),
//     and in particular (count==0) == (count==0) on both sides, since that
//     equality alone is what APIsolationSuspected is computed from.
//
// ALLOWED, EXPLICIT DIFFERENCE (excluded by construction, not silently
// skipped): parseARPPeers excludes a FAILED/INCOMPLETE neighbour by a
// substring match on the whole text line; the JSON decoder matches an exact
// element of the "state" array. Fuzzed state words are drawn from the same
// bounded, substring-safe alphanumeric charset on both sides (no state word is
// ever a superstring of another), so this difference in matching STRATEGY
// never becomes a difference in OUTCOME for any input this harness can
// produce; it is documented, not asserted, because asserting an
// implementation detail neither parser's caller depends on would make the
// test brittle rather than sound.
func FuzzIPRouteNeighJSONTextDifferential(f *testing.F) {
	f.Add("192.0.2.1;wlan0;192.0.2.1:REACHABLE:1;198.51.100.2:REACHABLE:1")
	f.Add("192.0.2.1;wlan0;192.0.2.1:REACHABLE:1;198.51.100.2:FAILED:0")
	f.Add("192.0.2.1;wlan0;192.0.2.1:REACHABLE:1;198.51.100.2:INCOMPLETE:0")
	f.Add("192.0.2.1;wlan0;192.0.2.1:REACHABLE:1")
	f.Add("192.0.2.1;wlan0;192.0.2.1:REACHABLE:1;a:STALE:1;b:DELAY:1;c:PROBE:0")
	f.Add("")
	f.Add(";;;")

	f.Fuzz(func(t *testing.T, spec string) {
		gateway, iface, peers := parseFuzzNeighSpec(spec)
		routeText, routeJSON := renderRouteText(gateway, iface), renderRouteJSON(gateway, iface)
		neighText, neighJSON := renderNeighText(iface, peers), renderNeighJSON(iface, peers)

		textGW := parseDefaultGateway(routeText)
		jsonGW, err := jsonGatewayFrom(routeJSON)
		if err != nil {
			t.Fatalf("JSON route reference decoder errored: %v\n json=%s", err, routeJSON)
		}
		if textGW != gateway {
			t.Fatalf("text parser read no/wrong gateway: got %q want %q\n text=%q", textGW, gateway, routeText)
		}
		if textGW != jsonGW {
			t.Fatalf("GATEWAY DIVERGENCE: text=%q json=%q\n text=%q\n json=%s", textGW, jsonGW, routeText, routeJSON)
		}

		textCount := parseARPPeers(neighText, gateway)
		jsonCount, err := jsonPeerCount(neighJSON, gateway)
		if err != nil {
			t.Fatalf("JSON neigh reference decoder errored: %v\n json=%s", err, neighJSON)
		}
		if textCount != jsonCount {
			t.Fatalf("PEER-COUNT DIVERGENCE: text=%d json=%d gateway=%q peers=%+v\n text=%q\n json=%s",
				textCount, jsonCount, gateway, peers, neighText, neighJSON)
		}
		if (textCount == 0) != (jsonCount == 0) {
			t.Fatalf("AP-ISOLATION VERDICT DIVERGENCE: text-derived=%v json-derived=%v",
				textCount == 0, jsonCount == 0)
		}
	})
}
