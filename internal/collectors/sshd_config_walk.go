package collectors

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/keyorixhq/dashdiag/internal/source"
)

// sshdMaxIncludeDepth mirrors OpenSSH's READCONF_MAX_DEPTH: deeper Include
// chains are rejected by sshd, and the bound keeps an Include loop finite here.
const sshdMaxIncludeDepth = 16

// sshdMaxIncludeFiles bounds the total number of config files one walk reads.
// Depth alone does not bound fan-out: a glob matching many files, or files that
// include each other through different globs, multiply within the depth limit.
const sshdMaxIncludeFiles = 256

// sshdAccumulatingKeys are the keywords sshd collects from every directive
// instead of keeping the first one (several AllowUsers lines add up).
var sshdAccumulatingKeys = map[string]bool{
	"allowusers": true, "allowgroups": true, "denyusers": true, "denygroups": true,
	"port": true, "listenaddress": true, "hostkey": true, "acceptenv": true,
}

// sshdConfigWalk replays sshd_config files the way sshd reads them (#1203):
// Include is expanded where it appears, Match blocks are skipped (a Match
// ends with the file it appears in, confirmed against sshd -T), and for each
// keyword only the first obtained value reaches apply. Last-wins parsing let a
// later "PasswordAuthentication no" hide an earlier "yes" that sshd applies.
type sshdConfigWalk struct {
	apply      func(key string, fields []string)
	seen       map[string]bool
	visited    map[string]bool // cleaned paths already walked (Include loops, diamonds)
	filesRead  int             // files walked so far, against sshdMaxIncludeFiles
	readAny    bool            // at least one file was read
	sawInclude bool            // a global Include directive was found
	unreadable bool            // a file could not be read (permission, size) or the Include walk hit its budget
	// probe reads files with readFileProbe: a walk older capture bundles never
	// recorded (the Match scan after `sshd -T`) must not count as a replay gap.
	probe bool
	// matchKeys holds every keyword set inside a Match block (other than
	// "Match all"). sshd -T prints the global policy only, so this is how a
	// conditional override of root login or password auth is noticed.
	matchKeys map[string]bool
}

func newSSHDConfigWalk(apply func(key string, fields []string)) *sshdConfigWalk {
	return &sshdConfigWalk{apply: apply, seen: make(map[string]bool), visited: make(map[string]bool), matchKeys: make(map[string]bool)}
}

// file reads one config file and walks it. It returns true when the file was
// read. A permission-denied or oversized file sets unreadable so callers say
// "couldn't audit SSH" rather than reporting the compiled defaults as real.
func (w *sshdConfigWalk) file(path string, depth int) bool {
	path = filepath.Clean(path)
	if w.visited[path] {
		return false // already walked; sshd would apply first-wins to the same values
	}
	if w.filesRead >= sshdMaxIncludeFiles {
		w.unreadable = true // walk incomplete: callers must not report a verdict
		return false
	}
	w.visited[path] = true
	w.filesRead++
	read := readFile
	if w.probe {
		read = readFileProbe
	}
	data, err := read(path) // #nosec G304 -- well-known config paths and their Includes
	if err != nil {
		if os.IsPermission(err) || errors.Is(err, errFileTooLarge) {
			w.unreadable = true
		}
		return false
	}
	w.readAny = true
	w.text(string(data), depth)
	return true
}

// text walks config content. depth is the Include nesting level of content.
func (w *sshdConfigWalk) text(content string, depth int) {
	scanner := newLineReader(content)
	inMatch := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		if key == "match" {
			inMatch = !strings.EqualFold(fields[1], "all")
			continue
		}
		if inMatch {
			w.matchKeys[key] = true
			continue // conditional override, not the global policy
		}
		if key == "include" {
			w.include(fields[1:], depth)
			continue
		}
		if !sshdAccumulatingKeys[key] {
			if w.seen[key] {
				continue
			}
			w.seen[key] = true
		}
		w.apply(key, fields)
	}
}

// include expands Include patterns in place. Relative patterns are taken
// relative to /etc/ssh and matches are walked in lexical order, as sshd does.
func (w *sshdConfigWalk) include(patterns []string, depth int) {
	w.sawInclude = true
	if depth >= sshdMaxIncludeDepth {
		w.unreadable = true // chain cut short: the walk is incomplete
		return
	}
	for _, p := range patterns {
		if !filepath.IsAbs(p) {
			p = filepath.Join("/etc/ssh", p)
		}
		for _, f := range w.glob(filepath.Clean(p)) {
			w.file(f, depth+1)
		}
	}
}

// glob lists the files a pattern matches, in lexical order. A directory that
// could not be listed marks the walk unreadable. In a probe walk a pattern the
// replayed bundle never recorded does too, without counting a replay gap: the
// walk is then incomplete, never "no drop-ins".
func (w *sshdConfigWalk) glob(pattern string) []string {
	if w.probe {
		if _, err := source.GlobProbe(curSource(), pattern); errors.Is(err, source.ErrNotRecorded) {
			w.unreadable = true
			return nil
		}
	}
	files, dirUnreadable, err := globChecked(pattern)
	if dirUnreadable {
		w.unreadable = true // drop-ins exist but could not be listed
	}
	if err != nil {
		return nil
	}
	sort.Strings(files)
	return files
}
