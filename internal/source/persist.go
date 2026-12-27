package source

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
)

// On-disk index records (files/index.json, commands/index.json).
type fileIndexEntry struct {
	Path     string `json:"path"`
	Blob     string `json:"blob,omitempty"`
	NotExist bool   `json:"not_exist,omitempty"`
	Perm     bool   `json:"perm,omitempty"` // present but unreadable (permission denied)
	Err      string `json:"err,omitempty"`
}

type cmdIndexEntry struct {
	Argv       []string `json:"argv"`
	StdoutBlob string   `json:"stdout,omitempty"`
	StderrBlob string   `json:"stderr,omitempty"`
	Exit       int      `json:"exit"`
	Absent     bool     `json:"absent,omitempty"`
	Err        string   `json:"err,omitempty"`
}

type linkIndexEntry struct {
	Path     string `json:"path"`
	Target   string `json:"target,omitempty"`
	NotExist bool   `json:"not_exist,omitempty"`
	Perm     bool   `json:"perm,omitempty"`
	Err      string `json:"err,omitempty"`
}

type statIndexEntry struct {
	Path     string   `json:"path"`
	Meta     FileMeta `json:"meta"`
	NotExist bool     `json:"not_exist,omitempty"`
	Perm     bool     `json:"perm,omitempty"`
	Err      string   `json:"err,omitempty"`
}

type dirErrIndexEntry struct {
	Path     string `json:"path"`
	NotExist bool   `json:"not_exist,omitempty"`
	Perm     bool   `json:"perm,omitempty"`
	Err      string `json:"err,omitempty"`
}

type statfsIndexEntry struct {
	Path     string     `json:"path"`
	Info     StatfsInfo `json:"info"`
	NotExist bool       `json:"not_exist,omitempty"`
	Perm     bool       `json:"perm,omitempty"`
	Err      string     `json:"err,omitempty"`
}

// writeBlobNoFollow writes a Save() blob to a deterministic path
// (files/blobs/%04d, commands/blobs/%04d.out/.err), refusing to follow an
// existing symlink there. Latent today, not exploitable: Save's sole caller
// (SaveTarball) always passes a private os.MkdirTemp(0o700) dir, so nothing
// else can plant a symlink at these paths before Save runs. Fixed anyway for
// consistency with every other predictable-path writer in the codebase
// (cmd/root.go's createOutFile, cmd/writefile.go's writeFileNoFollow,
// internal/render/writefile.go's writeReportFileNoFollow) — Save is exported
// and has no control over what directory a future caller points it at.
func writeBlobNoFollow(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, perm) // #nosec G304 -- O_NOFOLLOW blocks symlink-follow
	if errors.Is(err, syscall.ELOOP) {
		return fmt.Errorf("refusing to write through a symlink at %q", path)
	}
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// Save writes the bundle to dir in the raw-v1 layout (creating dir if needed).
func (b *Bundle) Save(dir string) error {
	b.mu.RLock()
	defer b.mu.RUnlock()

	// 0o700/0o600: a capture bundle can carry sensitive host data (hostnames,
	// IPs, disk serials, journald lines, and any secrets in captured
	// files/commands — see cmd/capture_raw.go's own doc comment on this).
	// Save() is exported and has no control over what directory a caller
	// points it at, so it must not rely on the caller (today, only
	// SaveTarball's private os.MkdirTemp dir) to keep it private — write
	// restrictively here too, defense in depth.
	for _, sub := range []string{"files/blobs", "commands/blobs"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return err
		}
	}
	if err := writeJSON(filepath.Join(dir, "manifest.json"), b.Manifest); err != nil {
		return err
	}

	// Files
	var fidx []fileIndexEntry
	n := 0
	for _, path := range sortedKeys(b.files) {
		rec := b.files[path]
		e := fileIndexEntry{Path: path, NotExist: rec.notExist, Perm: rec.permission, Err: rec.errText}
		if !rec.notExist && rec.errText == "" {
			blob := fmt.Sprintf("files/blobs/%04d", n)
			n++
			if err := writeBlobNoFollow(filepath.Join(dir, blob), rec.data, 0o600); err != nil {
				return err
			}
			e.Blob = blob
		}
		fidx = append(fidx, e)
	}
	if err := writeJSON(filepath.Join(dir, "files/index.json"), fidx); err != nil {
		return err
	}

	// Globs and dirs (plain maps)
	if err := writeJSON(filepath.Join(dir, "globs.json"), b.globs); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(dir, "dirs.json"), b.dirs); err != nil {
		return err
	}
	if len(b.dirErrs) > 0 { // absent file = none recorded, so older readers/bundles are unaffected
		didx := make([]dirErrIndexEntry, 0, len(b.dirErrs))
		for _, path := range sortedKeys(b.dirErrs) {
			rec := b.dirErrs[path]
			didx = append(didx, dirErrIndexEntry{Path: path, NotExist: rec.notExist, Perm: rec.permission, Err: rec.errText})
		}
		if err := writeJSON(filepath.Join(dir, "direrrs.json"), didx); err != nil {
			return err
		}
	}

	// Links, stats, statfs — inline metadata sections, no blobs.
	if err := b.saveInlineMeta(dir); err != nil {
		return err
	}

	// Commands
	var cidx []cmdIndexEntry
	cn := 0
	for _, key := range sortedKeys(b.cmds) {
		rec := b.cmds[key]
		e := cmdIndexEntry{Argv: splitKey(key), Exit: rec.res.ExitCode, Absent: rec.absent, Err: rec.errText}
		if len(rec.res.Stdout) > 0 {
			e.StdoutBlob = fmt.Sprintf("commands/blobs/%04d.out", cn)
			if err := writeBlobNoFollow(filepath.Join(dir, e.StdoutBlob), rec.res.Stdout, 0o600); err != nil {
				return err
			}
		}
		if len(rec.res.Stderr) > 0 {
			e.StderrBlob = fmt.Sprintf("commands/blobs/%04d.err", cn)
			if err := writeBlobNoFollow(filepath.Join(dir, e.StderrBlob), rec.res.Stderr, 0o600); err != nil {
				return err
			}
		}
		cn++
		cidx = append(cidx, e)
	}
	return writeJSON(filepath.Join(dir, "commands/index.json"), cidx)
}

// saveInlineMeta writes the three inline (blob-free) metadata sections —
// symlink targets, os.Stat metadata, and syscall.Statfs stats. Split out of Save
// to keep it under the funlen limit; callers hold b.mu.RLock.
func (b *Bundle) saveInlineMeta(dir string) error {
	lidx := make([]linkIndexEntry, 0, len(b.links))
	for _, path := range sortedKeys(b.links) {
		rec := b.links[path]
		lidx = append(lidx, linkIndexEntry{
			Path: path, Target: rec.target, NotExist: rec.notExist, Perm: rec.permission, Err: rec.errText,
		})
	}
	if err := writeJSON(filepath.Join(dir, "links.json"), lidx); err != nil {
		return err
	}

	sidx := make([]statIndexEntry, 0, len(b.stats))
	for _, path := range sortedKeys(b.stats) {
		rec := b.stats[path]
		sidx = append(sidx, statIndexEntry{
			Path: path, Meta: rec.meta, NotExist: rec.notExist, Perm: rec.permission, Err: rec.errText,
		})
	}
	if err := writeJSON(filepath.Join(dir, "stats.json"), sidx); err != nil {
		return err
	}

	sfidx := make([]statfsIndexEntry, 0, len(b.statfss))
	for _, path := range sortedKeys(b.statfss) {
		rec := b.statfss[path]
		sfidx = append(sfidx, statfsIndexEntry{
			Path: path, Info: rec.info, NotExist: rec.notExist, Perm: rec.permission, Err: rec.errText,
		})
	}
	return writeJSON(filepath.Join(dir, "statfs.json"), sfidx)
}

// safeBlobJoin joins dir with an index entry's blob path (fileIndexEntry.Blob,
// cmdIndexEntry.StdoutBlob/StderrBlob), rejecting the result if it escapes
// dir. These fields are attacker-controlled JSON string values read straight
// out of a bundle's index files — not tar member names, so the traversal
// guard tarball.go applies during extraction never sees them. A legitimate
// bundle only ever writes fixed-shape values here (files/blobs/%04d,
// commands/blobs/%04d.out/.err — see Save), so any value that resolves
// outside dir is a crafted bundle, never a real one.
func safeBlobJoin(dir, rel string) (string, error) {
	full := filepath.Join(dir, rel)
	base := filepath.Clean(dir)
	if full != base && !strings.HasPrefix(full, base+string(filepath.Separator)) {
		return "", fmt.Errorf("source: blob path %q escapes bundle directory", rel)
	}
	return full, nil
}

// Load reads a bundle previously written by Save.
func Load(dir string) (*Bundle, error) {
	return loadFrom(func(rel string) ([]byte, error) {
		p, err := safeBlobJoin(dir, rel)
		if err != nil {
			return nil, err
		}
		return os.ReadFile(p)
	})
}

// memRoot is the virtual directory LoadFiles resolves blob paths against, so a path that
// would escape a bundle directory on disk escapes (and is refused) here in the same way.
const memRoot = "/bundle"

// LoadFiles builds a Bundle from the files of a saved bundle held in memory, keyed by their
// slash-separated path below the bundle directory (the same layout Save writes). It decodes
// through the same code as Load, with the same checks and errors, and never touches the
// disk. Every byte is copied, so the caller's map is never aliased by the Bundle.
func LoadFiles(files map[string][]byte) (*Bundle, error) {
	return loadWith(memReader(files), nil)
}

func memReader(files map[string][]byte) func(rel string) ([]byte, error) {
	return func(rel string) ([]byte, error) {
		full := path.Join(memRoot, filepath.ToSlash(rel))
		if full != memRoot && !strings.HasPrefix(full, memRoot+"/") {
			return nil, fmt.Errorf("source: blob path %q escapes bundle directory", rel)
		}
		data, ok := files[strings.TrimPrefix(full, memRoot+"/")]
		if !ok {
			return nil, &fs.PathError{Op: "open", Path: full, Err: fs.ErrNotExist}
		}
		// Never nil, like os.ReadFile of an empty blob.
		return append(make([]byte, 0, len(data)), data...), nil
	}
}

// loadFrom is the one decoder behind Load and LoadFiles; read returns the bytes of one
// file of the bundle by its path relative to the bundle directory.
func loadFrom(read func(rel string) ([]byte, error)) (*Bundle, error) {
	return loadWith(read, nil)
}

// loadWith is loadFrom with an optional replacement for decoding one JSON file into v
// (Loader uses it to skip decoding an index file it has already seen).
func loadWith(read func(rel string) ([]byte, error), decodeFile func(rel string, v any) error) (*Bundle, error) {
	decode := decodeFile
	if decode == nil {
		decode = func(rel string, v any) error {
			data, err := read(rel)
			if err != nil {
				return err
			}
			return json.Unmarshal(data, v)
		}
	}
	b := NewBundle()
	if err := decode("manifest.json", &b.Manifest); err != nil {
		return nil, err
	}
	if b.Manifest.Format != FormatVersion {
		return nil, fmt.Errorf("source: bundle format %q, this binary expects %q", b.Manifest.Format, FormatVersion)
	}

	var fidx []fileIndexEntry
	if err := decode("files/index.json", &fidx); err != nil {
		return nil, err
	}
	for _, e := range fidx {
		rec := fileRec{notExist: e.NotExist, permission: e.Perm, errText: e.Err}
		if e.Blob != "" {
			data, err := read(e.Blob)
			if err != nil {
				return nil, err
			}
			rec.data = data
		}
		b.files[e.Path] = rec
	}

	_ = decode("globs.json", &b.globs)
	_ = decode("dirs.json", &b.dirs)

	// Failed ReadDirs — optional so older bundles (pre-direrrs) still load.
	var didx []dirErrIndexEntry
	_ = decode("direrrs.json", &didx)
	for _, e := range didx {
		b.dirErrs[e.Path] = dirErrRec{notExist: e.NotExist, permission: e.Perm, errText: e.Err}
	}

	// Symlinks — optional so older bundles (pre-links) still load.
	var lidx []linkIndexEntry
	_ = decode("links.json", &lidx)
	for _, e := range lidx {
		b.links[e.Path] = linkRec{target: e.Target, notExist: e.NotExist, permission: e.Perm, errText: e.Err}
	}

	// Stats — optional so older bundles (pre-stats) still load.
	var sidx []statIndexEntry
	_ = decode("stats.json", &sidx)
	for _, e := range sidx {
		b.stats[e.Path] = statRec{meta: e.Meta, notExist: e.NotExist, permission: e.Perm, errText: e.Err}
	}

	// Statfs — optional so older bundles (pre-statfs) still load.
	var sfidx []statfsIndexEntry
	_ = decode("statfs.json", &sfidx)
	for _, e := range sfidx {
		b.statfss[e.Path] = statfsRec{info: e.Info, notExist: e.NotExist, permission: e.Perm, errText: e.Err}
	}

	var cidx []cmdIndexEntry
	if err := decode("commands/index.json", &cidx); err != nil {
		return nil, err
	}
	for _, e := range cidx {
		rec := cmdRec{res: Result{ExitCode: e.Exit}, absent: e.Absent, errText: e.Err}
		// internal-source-01-03: mirror the file-blob path above — a
		// path-traversal attempt or a corrupted/missing blob file must fail
		// Load() loudly, not silently substitute empty Stdout/Stderr. Replay
		// exists specifically to reproduce captured command output faithfully;
		// substituting "" for a genuine read failure would replay as if the
		// command legitimately produced no output, which many collectors
		// distinguish from "command not run" — a false signal on top of a
		// data-integrity failure.
		if e.StdoutBlob != "" {
			var err error
			if rec.res.Stdout, err = read(e.StdoutBlob); err != nil {
				return nil, err
			}
		}
		if e.StderrBlob != "" {
			var err error
			if rec.res.Stderr, err = read(e.StderrBlob); err != nil {
				return nil, err
			}
		}
		if len(e.Argv) > 0 {
			b.cmds[cmdKey(e.Argv[0], e.Argv[1:])] = rec
		}
	}
	return b, nil
}
