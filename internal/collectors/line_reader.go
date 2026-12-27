package collectors

import "strings"

// lineReader walks the lines of a string with the bufio.Scanner calls the
// parsers already use (Scan, Text, Err). A bufio.Scanner over a string stops
// silently at the first line over 64 KiB, so everything after it is lost and
// the parse reads as "nothing there" (no firewall, no rules, no VLANs); a
// string has no read to fail, so every line is always delivered. Like
// bufio.ScanLines it drops a trailing "\r" and the empty piece after a final "\n".
type lineReader struct {
	lines []string
	pos   int
}

func newLineReader(s string) *lineReader {
	lines := strings.Split(s, "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	return &lineReader{lines: lines}
}

// Scan advances to the next line and reports whether there is one.
func (l *lineReader) Scan() bool {
	if l.pos >= len(l.lines) {
		return false
	}
	l.pos++
	return true
}

// Text returns the current line.
func (l *lineReader) Text() string { return strings.TrimSuffix(l.lines[l.pos-1], "\r") }

// Err is always nil: see the type comment.
func (l *lineReader) Err() error { return nil }
