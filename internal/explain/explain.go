// Package explain holds the knowledge content behind `dsd explain <topic>` — a
// plain-language description of what each health check diagnoses, why it matters,
// how dsd decides severity, and how to investigate and fix it. It is static
// content: no host access, no collectors, so it can never produce a wrong verdict.
package explain

import (
	"slices"
	"sort"
	"strings"
)

// Topic is one explainable subsystem/check.
type Topic struct {
	Key     string   `json:"key"`
	Title   string   `json:"title"`
	Aliases []string `json:"aliases,omitempty"`
	Summary string   `json:"summary"`       // one line
	Checks  string   `json:"checks"`        // what dsd looks at
	Matters string   `json:"matters"`       // why it matters
	Verdict string   `json:"verdict"`       // how dsd assigns severity
	Look    []string `json:"investigate"`   // commands to investigate
	Fix     []string `json:"fix,omitempty"` // commands/steps to fix
}

// Lookup resolves a user query to a topic. It tries, in order: exact key, alias,
// then a unique prefix/substring match. The second return is the set of candidate
// keys when the query is ambiguous (more than one match) — empty on a clean hit.
func Lookup(query string) (*Topic, []string) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return nil, nil
	}
	for i := range topics {
		if topics[i].Key == q {
			return &topics[i], nil
		}
		if slices.Contains(topics[i].Aliases, q) {
			return &topics[i], nil
		}
	}
	// Fuzzy: collect topics whose key/alias contains the query.
	var hits []int
	for i := range topics {
		if strings.Contains(topics[i].Key, q) || aliasContains(topics[i].Aliases, q) {
			hits = append(hits, i)
		}
	}
	if len(hits) == 1 {
		return &topics[hits[0]], nil
	}
	if len(hits) > 1 {
		cands := make([]string, 0, len(hits))
		for _, i := range hits {
			cands = append(cands, topics[i].Key)
		}
		sort.Strings(cands)
		return nil, cands
	}
	return nil, nil
}

func aliasContains(aliases []string, q string) bool {
	for _, a := range aliases {
		if strings.Contains(a, q) {
			return true
		}
	}
	return false
}

// checkOverrides pins insight Check names whose generic lookup would land on
// the wrong topic. An empty value means "no topic covers this check", which is
// better than explaining a different subsystem.
var checkOverrides = map[string]string{
	"cpu thermal": "thermal",
	"services":    "", // endpoint reachability (dsd services); "services" is only a systemd alias
	"cgroup":      "", // --deep slice/unit CPU throttling and usage; "cgroup" only substring-matches the cgroupmemory aliases
}

// ForCheck maps a health insight's Check name (e.g. "CPU Load", "KernelSec") to a
// topic, or nil if none covers it. A subsystem qualifier after "/" is dropped
// first ("Network/DNS" resolves as "network"), the same reduction the report's
// check slug applies. Then exact overrides win, then the lowercased check, then
// its first word — so "CPU Load" resolves via "cpu". Used by `dsd health --explain`.
func ForCheck(check string) *Topic {
	c := strings.ToLower(strings.TrimSpace(check))
	if i := strings.IndexByte(c, '/'); i >= 0 {
		c = strings.TrimSpace(c[:i])
	}
	if key, ok := checkOverrides[c]; ok {
		if key == "" {
			return nil
		}
		t, _ := Lookup(key)
		return t
	}
	if t, _ := Lookup(c); t != nil {
		return t
	}
	if i := strings.IndexByte(c, ' '); i > 0 {
		if t, _ := Lookup(c[:i]); t != nil {
			return t
		}
	}
	return nil
}

// Search returns topics whose text (key, title, summary, checks, why-it-matters,
// or aliases) contains the query, case-insensitively — for `dsd explain --search`.
// Results are sorted by key. An empty query returns nil.
func Search(query string) []Topic {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return nil
	}
	var out []Topic
	for _, t := range topics {
		hay := strings.ToLower(strings.Join([]string{
			t.Key, t.Title, t.Summary, t.Checks, t.Matters, strings.Join(t.Aliases, " "),
		}, " "))
		if strings.Contains(hay, q) {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// Topics returns all topics sorted by key, for the index listing.
func Topics() []Topic {
	out := make([]Topic, len(topics))
	copy(out, topics)
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}
