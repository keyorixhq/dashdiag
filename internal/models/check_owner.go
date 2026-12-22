package models

import "strings"

// checkOwnerAlias maps an insight Check name that differs from the name of the
// collector result it comes from to that collector. The cgroup v2 insights are
// produced by the CPUDeep collector (its Cgroup field) but carry the check name
// "Cgroup".
var checkOwnerAlias = map[string]string{
	"Cgroup": "CPUDeep",
}

// CheckOwnerAlias returns the collector result name an insight's Check belongs to
// when that is not the Check itself ("" when there is no alias).
func CheckOwnerAlias(check string) string { return checkOwnerAlias[check] }

// CheckBase reduces an insight Check to the collector result name per-collector
// roll-ups are keyed by: a subsystem-qualified name ("Network/DNS") is cut at the
// slash, and an aliased name ("Cgroup") maps to its collector.
func CheckBase(check string) string {
	base := check
	if i := strings.IndexByte(base, '/'); i >= 0 {
		base = base[:i]
	}
	if owner, ok := checkOwnerAlias[base]; ok {
		return owner
	}
	return base
}
