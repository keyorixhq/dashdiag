//go:build linux

package collectors

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
)

// fuzzSystemdUnit is the small unit-listing model this harness renders to both
// `systemctl list-units --output=json` JSON and
// `systemctl list-units --no-legend --no-pager --plain` text -- the exact
// invocation listUnits() uses in systemd.go:327, whose result feeds
// SystemdInfo.FailedUnits (a direct CRIT/WARN input in checkSystemd).
type fuzzSystemdUnit struct {
	name        string // always carries a dot: real unit names always end
	bullet      bool   // in a type suffix (.service, .mount, ...)
	load        string
	active      string
	sub         string
	description string
}

// sanitizeUnitToken keeps a fuzzed token to the charset a real systemd unit
// name or list-units column word actually uses, so the text renderer's
// whitespace-delimited column format stays well-formed: a raw fuzzed string
// could otherwise contain spaces/newlines that fabricate extra columns, which
// is a renderer artifact, not a parser input real `systemctl` would produce.
func sanitizeUnitToken(s, fallback string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '-', r == '_', r == '.', r == '@', r == '\\':
			b.WriteRune(r)
		}
		if b.Len() > 40 {
			break
		}
	}
	if b.Len() == 0 {
		return fallback
	}
	return b.String()
}

// parseFuzzUnitSpec decodes a seed string into a unit list. One line per unit:
// "name|bullet|load|active|sub|description" (bullet is "1"/"0"). A malformed
// line, or a name sanitizing to empty, falls back to a safe synthetic unit so
// every seed still exercises the renderers.
func parseFuzzUnitSpec(spec string) []fuzzSystemdUnit {
	var units []fuzzSystemdUnit
	for i, line := range strings.Split(spec, "\n") {
		if line == "" {
			continue
		}
		f := strings.SplitN(line, "|", 6)
		for len(f) < 6 {
			f = append(f, "")
		}
		name := sanitizeUnitToken(f[0], fmt.Sprintf("fuzz%d.service", i))
		if !strings.Contains(name, ".") {
			name += ".service"
		}
		units = append(units, fuzzSystemdUnit{
			name:        name,
			bullet:      f[1] == "1",
			load:        sanitizeUnitToken(f[2], "loaded"),
			active:      sanitizeUnitToken(f[3], "active"),
			sub:         sanitizeUnitToken(f[4], "running"),
			description: sanitizeUnitToken(f[5], "fuzz unit"),
		})
		if len(units) >= 12 {
			break // bound the work; set equality doesn't need an unbounded list
		}
	}
	return units
}

// renderUnitsText renders `systemctl list-units --no-legend --no-pager
// --plain` -- one line per unit, no header (matching --no-legend), degraded
// units prefixed with the "*" bullet systemctl uses in a non-TTY/plain
// terminal (real systemctl uses UTF-8 "(bullet)"; ASCII "*" here keeps the
// test file pure ASCII, and parseUnitList's skip-logic only cares that
// fields[0] lacks a dot, not which marker it is).
func renderUnitsText(units []fuzzSystemdUnit) string {
	var b strings.Builder
	for _, u := range units {
		if u.bullet {
			b.WriteString("* ")
		}
		fmt.Fprintf(&b, "%s %s %s %s %s\n", u.name, u.load, u.active, u.sub, u.description)
	}
	return b.String()
}

// renderUnitsJSON renders `systemctl list-units --output=json`: a flat array,
// no bullet concept (that is a text/TTY decoration only).
func renderUnitsJSON(units []fuzzSystemdUnit) string {
	type jsonUnit struct {
		Unit        string `json:"unit"`
		Load        string `json:"load"`
		Active      string `json:"active"`
		Sub         string `json:"sub"`
		Description string `json:"description"`
	}
	out := make([]jsonUnit, 0, len(units))
	for _, u := range units {
		out = append(out, jsonUnit{u.name, u.load, u.active, u.sub, u.description})
	}
	b, _ := json.Marshal(out)
	return string(b)
}

// jsonUnitNames is the small test-only JSON reference decoder the brief calls
// for: dashdiag has no production JSON parser for `systemctl list-units`
// (listUnits always shells the --plain form), so this decodes exactly the
// array list-units --output=json documents (systemctl.xml, UnitListPrinter).
func jsonUnitNames(jsonOut string) ([]string, error) {
	var raw []struct {
		Unit string `json:"unit"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &raw); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(raw))
	for _, u := range raw {
		names = append(names, u.Unit)
	}
	return names, nil
}

// FuzzSystemctlListUnitsJSONTextDifferential (DD-JSONTEXT-DIFF-3) renders one
// unit-list state to `systemctl list-units --output=json` and to the --plain
// text form listUnits() actually shells (systemd.go:327), and compares the SET
// of unit names the production parser (parseUnitList, systemd.go:27) extracts
// from the text against this test's JSON reference decoder.
//
// ORACLE: parseUnitList(text) and jsonUnitNames(json), as sets, are equal.
// FailedUnits (a direct CRIT input in checkSystemd) is exactly this set
// restricted to --state=failed, so a divergence here is a verdict-input bug.
//
// ALLOWED, EXPLICIT DIFFERENCE (excluded by construction, not silently
// skipped): the bullet marker systemctl prints before a non-"active" unit in
// --plain output has no JSON equivalent (list-units --output=json never emits
// it); parseUnitList's fields[1]-fallback exists only to see past it. Every
// fuzzed name always carries the dot a real unit type suffix guarantees, so
// that fallback path is exercised (via the bullet) without ever being the only
// thing standing between a name and the empty set -- which would be a
// divergence against a input no real systemctl can produce.
func FuzzSystemctlListUnitsJSONTextDifferential(f *testing.F) {
	f.Add("sshd.service|0|loaded|failed|failed|OpenSSH server")
	f.Add("sshd.service|1|loaded|failed|failed|OpenSSH server")
	f.Add("a.service|0|loaded|active|running|x\nb.mount|1|loaded|failed|failed|y")
	f.Add("a.service|1|loaded|failed|failed|x\nb.service|1|loaded|failed|failed|y")
	f.Add("weird@1.service|1|not-found|inactive|dead|templated instance")
	f.Add("")
	f.Add("|||||")
	f.Add("x.service|0|loaded|active|running|v1.2.3 release notes")

	f.Fuzz(func(t *testing.T, spec string) {
		units := parseFuzzUnitSpec(spec)
		textOut, jsonOut := renderUnitsText(units), renderUnitsJSON(units)

		textNames, err := parseUnitList(strings.NewReader(textOut))
		if err != nil {
			t.Fatalf("text parser errored on well-formed input: %v\n text=%q", err, textOut)
		}
		jsonNames, err := jsonUnitNames(jsonOut)
		if err != nil {
			t.Fatalf("JSON reference decoder errored on well-formed input: %v\n json=%s", err, jsonOut)
		}

		textSet, jsonSet := sortedUnique(textNames), sortedUnique(jsonNames)
		if !equalStrings(textSet, jsonSet) {
			t.Fatalf("UNIT-LIST DIVERGENCE: text=%v json=%v units=%+v\n text=%q\n json=%s",
				textSet, jsonSet, units, textOut, jsonOut)
		}
	})
}

func sortedUnique(ss []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
