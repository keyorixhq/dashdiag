package source

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"slices"
	"sync"
)

// Loader is LoadFiles for a caller that loads many trees which share most of their bytes
// (a fuzz target re-rendering one recorded host with a knob changed). It remembers the
// decoded form of the larger index files, so an index that did not change is not parsed
// again. Results are identical to LoadFiles: an entry is reused only when its bytes are
// equal to the bytes it was decoded from (compared, not assumed), and what a Bundle takes
// from it is copied, so no Bundle shares mutable state with another or with the memo.
// A Loader is safe for concurrent use. The zero value is ready.
type Loader struct {
	mu   sync.Mutex
	memo map[*byte]loaderEntry
}

type loaderEntry struct {
	raw []byte // private copy of the decoded bytes
	v   any    // the decoded value, never handed out without a copy
}

// memoMinBytes is the size below which decoding is cheaper than a lookup.
const (
	memoMinBytes = 512
	memoMaxItems = 256
)

// Load decodes files like LoadFiles.
func (l *Loader) Load(files map[string][]byte) (*Bundle, error) {
	return loadWith(memReader(files), func(rel string, v any) error { return l.decode(files, rel, v) })
}

func (l *Loader) decode(files map[string][]byte, rel string, v any) error {
	raw, ok := files[rel]
	if !ok {
		return &fs.PathError{Op: "open", Path: rel, Err: fs.ErrNotExist}
	}
	if len(raw) < memoMinBytes {
		return json.Unmarshal(raw, v)
	}
	key := &raw[0]
	l.mu.Lock()
	e, hit := l.memo[key]
	l.mu.Unlock()
	if hit && bytes.Equal(e.raw, raw) && assignDecoded(v, e.v) {
		return nil
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return err
	}
	var keep any
	switch d := v.(type) {
	case *[]fileIndexEntry:
		keep = *d
	case *[]cmdIndexEntry:
		keep = *d
	case *[]statIndexEntry:
		keep = *d
	case *[]linkIndexEntry:
		keep = *d
	case *map[string][]string:
		keep = cloneLists(*d)
	default:
		return nil
	}
	l.mu.Lock()
	if l.memo == nil || len(l.memo) >= memoMaxItems {
		l.memo = map[*byte]loaderEntry{}
	}
	l.memo[key] = loaderEntry{raw: bytes.Clone(raw), v: keep}
	l.mu.Unlock()
	return nil
}

// assignDecoded sets *dst to a copy of the memoised value src. The entry slices are shared
// read-only: loadWith copies out of them into the Bundle and never writes to them.
func assignDecoded(dst, src any) bool {
	switch d := dst.(type) {
	case *[]fileIndexEntry:
		x, ok := src.([]fileIndexEntry)
		*d = x
		return ok
	case *[]cmdIndexEntry:
		x, ok := src.([]cmdIndexEntry)
		*d = x
		return ok
	case *[]statIndexEntry:
		x, ok := src.([]statIndexEntry)
		*d = x
		return ok
	case *[]linkIndexEntry:
		x, ok := src.([]linkIndexEntry)
		*d = x
		return ok
	case *map[string][]string:
		x, ok := src.(map[string][]string)
		if ok {
			*d = cloneLists(x)
		}
		return ok
	}
	return false
}

func cloneLists(m map[string][]string) map[string][]string {
	c := make(map[string][]string, len(m))
	for k, v := range m {
		c[k] = slices.Clone(v)
	}
	return c
}
