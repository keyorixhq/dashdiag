package collectors

import (
	"bufio"
	"io"
	"strings"
)

// sudoersMaxLine bounds one physical sudoers line. A longer line is a read that
// could not finish (bufio.ErrTooLong), reported to the caller as an error so the
// verdict is "unverified", never a silently shortened list.
const sudoersMaxLine = 4 << 20

// readSudoersLines returns the logical lines of a sudoers file: comments are
// removed, a line ending in a backslash is joined with the next one, and blank
// lines are dropped. A "#" starts a comment unless it is escaped, quoted or
// directly followed by a digit (that is a numeric uid, "#1000 ALL=(ALL) ...").
// A comment ends at its own newline, so a backslash inside a comment does not
// continue the line.
func readSudoersLines(r io.Reader) ([]string, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), sudoersMaxLine)
	var lines []string
	var pending strings.Builder
	flush := func() {
		if s := strings.TrimSpace(pending.String()); s != "" {
			lines = append(lines, s)
		}
		pending.Reset()
	}
	for sc.Scan() {
		s, commented := stripSudoersComment(sc.Text())
		trimmed := strings.TrimRight(s, " \t\r")
		if !commented && strings.HasSuffix(trimmed, `\`) {
			pending.WriteString(strings.TrimSuffix(trimmed, `\`))
			pending.WriteByte(' ')
			continue
		}
		pending.WriteString(s)
		flush()
	}
	flush()
	return lines, sc.Err()
}

// stripSudoersComment cuts s at the first "#" that starts a comment.
func stripSudoersComment(s string) (string, bool) {
	inQuote := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '"':
			inQuote = !inQuote
		case c == '#' && !inQuote && (i+1 >= len(s) || s[i+1] < '0' || s[i+1] > '9'):
			return s[:i], true
		}
	}
	return s, false
}

// splitSudoersList splits s at top-level commas: not inside double quotes or
// parentheses and not escaped with a backslash.
func splitSudoersList(s string) []string {
	var parts []string
	depth, start := 0, 0
	inQuote := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '"':
			inQuote = !inQuote
		case inQuote:
		case c == '(':
			depth++
		case c == ')':
			if depth > 0 {
				depth--
			}
		case c == ',' && depth == 0:
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}

// sudoersDefault is one setting of a "Defaults" line.
type sudoersDefault struct {
	name     string
	value    string
	hasValue bool
	negated  bool
	scoped   bool // Defaults@host, Defaults:user, Defaults!cmnd, Defaults>runas
}

// parseSudoersDefaults returns the settings of a Defaults line (nil when line
// is not one).
func parseSudoersDefaults(line string) []sudoersDefault {
	rest, ok := strings.CutPrefix(line, "Defaults")
	if !ok {
		return nil
	}
	scoped := false
	if rest != "" {
		switch rest[0] {
		case ' ', '\t':
		case '@', ':', '!', '>':
			scoped = true
		default:
			return nil
		}
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return nil
	}
	if scoped {
		// The scope is the first word; the settings follow it.
		fields = fields[1:]
	}
	var out []sudoersDefault
	for _, item := range splitSudoersList(strings.Join(fields, " ")) {
		item = strings.TrimSpace(item)
		d := sudoersDefault{scoped: scoped}
		if strings.HasPrefix(item, "!") {
			d.negated = true
			item = strings.TrimSpace(item[1:])
		}
		name, value, hasValue := strings.Cut(item, "=")
		d.name = strings.TrimRight(strings.TrimSpace(name), "+-")
		d.value, d.hasValue = strings.TrimSpace(value), hasValue
		if d.name != "" {
			out = append(out, d)
		}
	}
	return out
}

// sudoersRule is what the checks need to know about one user specification.
type sudoersRule struct {
	user     string
	nopasswd bool // some command is granted without a password
	allCmds  bool // ALL commands are granted without a password
}

// parseSudoersRule reads "user host = (runas) TAGS: cmd, cmd ..." (comments
// already removed). ok is false for lines that are not a user specification
// (Defaults, aliases, anything without "=").
func parseSudoersRule(line string) (sudoersRule, bool) {
	fields := strings.Fields(line)
	if len(fields) == 0 || strings.HasPrefix(line, "Defaults") || strings.HasSuffix(fields[0], "_Alias") {
		return sudoersRule{}, false
	}
	_, spec, found := strings.Cut(line, "=")
	if !found {
		return sudoersRule{}, false
	}
	rule := sudoersRule{user: fields[0]}
	nopasswd := false
	for _, entry := range splitSudoersList(spec) {
		// "host1 = cmds : host2 = cmds": a new host spec starts with fresh tags.
		pieces := splitSudoersHostSpecs(entry)
		for i, piece := range pieces {
			if i > 0 {
				nopasswd = false
				if _, after, ok := strings.Cut(piece, "="); ok {
					piece = after
				}
			}
			cmd := piece
			nopasswd, cmd = sudoersEntryTags(cmd, nopasswd)
			if nopasswd {
				rule.nopasswd = true
				if cmd == "ALL" {
					rule.allCmds = true
				}
			}
		}
	}
	// Safety net: a NOPASSWD tag the walk above could not place is still a
	// passwordless grant. Listing the user is the safe error; for ALL assume ALL.
	if !rule.nopasswd && sudoersHasLooseNopasswd(spec) {
		rule.nopasswd = true
		rule.allCmds = rule.user == "ALL"
	}
	return rule, true
}

// sudoersOptionKeys are the option words that may stand between the runas group
// and the tags of a command (SELinux, AppArmor, Solaris privileges, time and
// directory limits): "TYPE=sysadm_t ROLE=sysadm_r NOPASSWD: ALL".
var sudoersOptionKeys = map[string]bool{
	"TYPE": true, "ROLE": true, "APPARMOR_PROFILE": true, "PRIVS": true,
	"LIMITPRIVS": true, "NOTBEFORE": true, "NOTAFTER": true, "TIMEOUT": true,
	"CWD": true, "CHROOT": true,
}

// skipSudoersOption removes one leading KEY=value option (the value may be
// double-quoted) and reports whether there was one.
func skipSudoersOption(s string) (string, bool) {
	key, val, ok := strings.Cut(s, "=")
	if !ok || !sudoersOptionKeys[key] {
		return s, false
	}
	inQuote := false
	for i := 0; i < len(val); i++ {
		switch c := val[i]; {
		case c == '\\':
			i++
		case c == '"':
			inQuote = !inQuote
		case !inQuote && (c == ' ' || c == '\t'):
			return strings.TrimSpace(val[i:]), true
		}
	}
	return "", true
}

// splitSudoersHostSpecs splits "h1 = cmds : h2 = cmds" at the colon that starts
// the next host spec. The colon needs no spaces around it ("a:h2=NOPASSWD: ALL"),
// but a tag colon (NOPASSWD:), a digest colon (sha256:...), an escaped colon and a
// colon inside quotes do not split.
func splitSudoersHostSpecs(s string) []string {
	var parts []string
	start := 0
	inQuote := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '"':
			inQuote = !inQuote
		case c == ':' && !inQuote && startsSudoersHostSpec(s[i+1:]) && !isSudoersTagOrDigest(lastSudoersWord(s[:i])):
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}

// startsSudoersHostSpec reports whether s begins with "host =" (not an option).
func startsSudoersHostSpec(s string) bool {
	s = strings.TrimLeft(s, " \t")
	end := strings.IndexAny(s, " \t=:,()\"\\")
	if end <= 0 || sudoersOptionKeys[s[:end]] {
		return false
	}
	return strings.HasPrefix(strings.TrimLeft(s[end:], " \t"), "=")
}

func lastSudoersWord(s string) string {
	return s[strings.LastIndexAny(s, " \t")+1:]
}

// sudoersKeyBefore returns the word that ends s, up to the previous separator.
func sudoersKeyBefore(s string) string {
	return s[strings.LastIndexAny(s, " \t=:,")+1:]
}

func isSudoersTagOrDigest(w string) bool {
	switch strings.ToLower(w) {
	case "sha224", "sha256", "sha384", "sha512":
		return true
	}
	return isSudoersTag(w)
}

// sudoersHasLooseNopasswd reports whether the specification text has a
// "NOPASSWD:" outside quotes that stands where a tag can stand: at the start,
// after "=", ")", "," or ":", or after an option word, not as part of a command
// or its arguments.
func sudoersHasLooseNopasswd(spec string) bool {
	inQuote := false
	for i := 0; i < len(spec); i++ {
		switch c := spec[i]; {
		case c == '\\':
			i++
		case c == '"':
			inQuote = !inQuote
		case !inQuote && strings.HasPrefix(spec[i:], "NOPASSWD:") && atSudoersTagPosition(spec[:i]):
			return true
		}
	}
	return false
}

func atSudoersTagPosition(before string) bool {
	b := strings.TrimRight(before, " \t")
	if b == "" {
		return true
	}
	switch b[len(b)-1] {
	case '=', ')', ',', ':':
		return true
	case '"':
		open := strings.LastIndexByte(b[:len(b)-1], '"')
		if open < 1 || b[open-1] != '=' {
			return false
		}
		return isSudoersTag(sudoersKeyBefore(b[:open-1]))
	}
	if len(b) == len(before) {
		return false // glued to the previous word, e.g. /opt/NOPASSWD:x
	}
	// Any upper-case KEY=value counts here, so an option word added by a newer
	// sudo cannot hide the tag.
	word := lastSudoersWord(b)
	eq := strings.LastIndexByte(word, '=')
	return eq >= 0 && isSudoersTag(sudoersKeyBefore(word[:eq]))
}

// sudoersEntryTags strips the runas group and the TAG: words in front of one
// command and returns the NOPASSWD state in force for it (tags stay in force for
// later entries until PASSWD) and the command.
func sudoersEntryTags(entry string, nopasswd bool) (bool, string) {
	s := strings.TrimSpace(entry)
	for {
		if strings.HasPrefix(s, "(") {
			end := strings.Index(s, ")")
			if end < 0 {
				return nopasswd, ""
			}
			s = strings.TrimSpace(s[end+1:])
			continue
		}
		if rest, ok := skipSudoersOption(s); ok {
			s = rest
			continue
		}
		word, rest, hasColon := strings.Cut(s, ":")
		if tag := strings.TrimSpace(word); hasColon && isSudoersTag(tag) {
			switch tag {
			case "NOPASSWD":
				nopasswd = true
			case "PASSWD":
				nopasswd = false
			}
			s = strings.TrimSpace(rest)
			continue
		}
		return nopasswd, strings.TrimSpace(s)
	}
}

func isSudoersTag(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 'A' || c > 'Z') && c != '_' {
			return false
		}
	}
	return s != ""
}
