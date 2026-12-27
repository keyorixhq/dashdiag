package cvedata

import "strings"

// MentionsCVE reports whether text names the whole CVE identifier id
// (case-insensitive). A plain substring test is wrong because CVE sequence
// numbers are variable length: CVE-2024-1234 is a prefix of CVE-2024-12345.
// The match must therefore not be preceded by a letter, digit or '-' and must
// not be followed by a digit.
func MentionsCVE(text, id string) bool {
	id = strings.ToUpper(strings.TrimSpace(id))
	if id == "" {
		return false
	}
	upper := strings.ToUpper(text)
	for from := 0; from < len(upper); {
		i := strings.Index(upper[from:], id)
		if i < 0 {
			return false
		}
		start := from + i
		end := start + len(id)
		if (start == 0 || !isCVEIDLead(upper[start-1])) && (end == len(upper) || !isDigit(upper[end])) {
			return true
		}
		from = start + 1
	}
	return false
}

func isCVEIDLead(c byte) bool {
	return isDigit(c) || (c >= 'A' && c <= 'Z') || c == '-'
}
