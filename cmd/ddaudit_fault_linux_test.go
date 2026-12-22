//go:build linux

package cmd

// Unverified-honesty oracle (DDAUDIT-2), part 1: the fault injector.
//
// faultSource wraps the real source.Replay (the layer every collector already reads
// through) and, for ONE chosen input and ONE failure mode, makes that input fail the
// way a real host can. It also records which input each collector touched, so the
// matrix is derived from what the collectors actually read, not from a hand list.
// Nothing in production code is touched: the wrapper is installed with
// collectors.SetSource, exactly as `dsd replay` does. See
// docs/fuzzing/unverified-honesty.md for what the oracle asserts.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"

	"github.com/keyorixhq/dashdiag/internal/source"
)

// faultMode is one way an input can fail to be read or measured.
type faultMode int

const (
	modeDeny       faultMode = iota // permission denied
	modeNotExist                    // path does not exist
	modeIOError                     // I/O error
	modePartError                   // some bytes, then an error
	modeTimeout                     // the read or tool did not finish in time
	modeEmpty                       // succeeds with nothing
	modeTruncated                   // succeeds with the first half only
	modeGarbage                     // succeeds with unrecognisable bytes
	modeToolAbsent                  // the tool is not installed
	numModes
)

var modeNames = [numModes]string{
	"deny", "not-exist", "io-error", "part-way", "timeout", "empty", "truncated", "garbage", "tool-absent",
}

func (m faultMode) String() string { return modeNames[m] }

// ddGarbage is non-empty text no collector's format contains: no digits, no
// separators a key/value or table parser would split on, and no word any tool prints.
const ddGarbage = "\x7fELF \x01\x02 <html><body>Bad Gateway</body></html> ¿¿ ## \xff\xfe QQQQ ~~ ??\n"

// inputID names one input a collector reads: its kind and key.
type inputID struct{ Kind, Key string }

func (i inputID) String() string { return i.Kind + ":" + i.Key }

func cmdInput(name string, args []string) inputID {
	return inputID{"cmd", strings.TrimSpace(name + " " + strings.Join(args, " "))}
}

// applies reports whether a failure mode is something a read of this kind can
// physically do (a stat has no half-written content, a tool cannot be "not found" as a
// file, and so on). Only applicable pairs are injected.
func applies(kind string, m faultMode) bool {
	switch kind {
	case "file", "cached":
		return m != modeToolAbsent
	case "cmd":
		return m != modeNotExist
	case "stat", "statfs":
		return m == modeDeny || m == modeNotExist || m == modeIOError || m == modeTimeout
	case "link":
		return m != modePartError && m != modeTruncated && m != modeToolAbsent
	case "glob":
		return m == modeDeny || m == modeIOError || m == modeTimeout || m == modeEmpty || m == modeTruncated || m == modeGarbage
	case "dir":
		return m != modePartError && m != modeToolAbsent
	}
	return false
}

type traceRec struct {
	seg int // index of the collector run that made the read, -1 outside any
	id  inputID
	ok  bool // the (unfaulted) read succeeded
}

// faultSource is a source.Source over a Replay with at most one armed fault.
type faultSource struct {
	inner *source.Replay

	mu       sync.Mutex
	calls    int // runner.GapCount calls: odd = collector start, even = collector end
	seg      int
	forgiven int // probe misses the real Replay does not count as gaps
	trace    []traceRec

	target *inputID
	mode   faultMode
	hits   int // times the armed fault was applied
}

func newFaultSource(rp *source.Replay, target *inputID, mode faultMode) *faultSource {
	return &faultSource{inner: rp, seg: -1, target: target, mode: mode}
}

// gapCount is installed as runner.GapCount. The runner calls it before and after each
// collector (one at a time), which also tells us where each collector's reads start
// and end, and it hands back the gap count the real replay would report.
func (f *faultSource) gapCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.calls%2 == 1 {
		f.seg = (f.calls - 1) / 2
	} else {
		f.seg = -1
	}
	return f.inner.Gaps() - f.forgiven
}

// forgiveProbe uncounts a miss made through source.RunProbe / source.StatProbe, which
// the real Replay recognises by type and does not count as a recording gap.
func (f *faultSource) forgiveProbe(err error) {
	if !errors.Is(err, source.ErrNotRecorded) {
		return
	}
	pcs := make([]uintptr, 8)
	n := runtime.Callers(3, pcs)
	frames := runtime.CallersFrames(pcs[:n])
	for {
		fr, more := frames.Next()
		if strings.HasSuffix(fr.Function, "source.RunProbe") || strings.HasSuffix(fr.Function, "source.StatProbe") {
			f.mu.Lock()
			f.forgiven++
			f.mu.Unlock()
			return
		}
		if !more {
			return
		}
	}
}

// note records the read and reports whether the armed fault fires on it.
func (f *faultSource) note(id inputID, err error) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.trace = append(f.trace, traceRec{seg: f.seg, id: id, ok: err == nil})
	if f.target != nil && f.seg >= 0 && *f.target == id && err == nil {
		f.hits++
		return true
	}
	return false
}

func pathErr(op, path string, err error) error { return &fs.PathError{Op: op, Path: path, Err: err} }

// failure is the error a data-less mode produces for a read of path.
func failure(op, path string, m faultMode) error {
	switch m {
	case modeDeny:
		return pathErr(op, path, fs.ErrPermission)
	case modeNotExist:
		return pathErr(op, path, fs.ErrNotExist)
	case modeIOError:
		return pathErr(op, path, syscall.EIO)
	case modeTimeout:
		return fmt.Errorf("%s %s: %w", op, path, context.DeadlineExceeded)
	}
	return pathErr(op, path, syscall.EIO)
}

func half(b []byte) []byte { return append([]byte(nil), b[:len(b)/2]...) }

func (f *faultSource) bytesRead(kind, path string, read func() ([]byte, error)) ([]byte, error) {
	data, err := read()
	if !f.note(inputID{kind, path}, err) || err != nil {
		return data, err
	}
	switch f.mode {
	case modeEmpty:
		return []byte{}, nil
	case modeTruncated:
		return half(data), nil
	case modeGarbage:
		return []byte(ddGarbage), nil
	case modePartError:
		return half(data), pathErr("read", path, io.ErrUnexpectedEOF)
	}
	return nil, failure("open", path, f.mode)
}

func (f *faultSource) ReadFile(path string) ([]byte, error) {
	return f.bytesRead("file", path, func() ([]byte, error) { return f.inner.ReadFile(path) })
}

func (f *faultSource) Cached(key string, produce func() ([]byte, error)) ([]byte, error) {
	return f.bytesRead("cached", key, func() ([]byte, error) { return f.inner.Cached(key, produce) })
}

func (f *faultSource) Glob(pattern string) ([]string, error) {
	m, err := f.inner.Glob(pattern)
	if !f.note(inputID{"glob", pattern}, err) || err != nil {
		return m, err
	}
	switch f.mode {
	case modeEmpty:
		return nil, nil
	case modeTruncated:
		return append([]string(nil), m[:len(m)/2]...), nil
	case modeGarbage:
		return []string{"/nonexistent/\x01garbage"}, nil
	}
	return nil, failure("glob", pattern, f.mode)
}

func (f *faultSource) ReadDir(dir string) ([]string, error) {
	n, err := f.inner.ReadDir(dir)
	if !f.note(inputID{"dir", dir}, err) || err != nil {
		return n, err
	}
	switch f.mode {
	case modeEmpty:
		return []string{}, nil
	case modeTruncated:
		return append([]string(nil), n[:len(n)/2]...), nil
	case modeGarbage:
		return []string{"\x01garbage"}, nil
	}
	return nil, failure("open", dir, f.mode)
}

func (f *faultSource) Readlink(path string) (string, error) {
	t, err := f.inner.Readlink(path)
	if !f.note(inputID{"link", path}, err) || err != nil {
		return t, err
	}
	switch f.mode {
	case modeEmpty:
		return "", nil
	case modeGarbage:
		return "\x01garbage", nil
	}
	return "", failure("readlink", path, f.mode)
}

func (f *faultSource) Stat(path string) (source.FileMeta, error) {
	m, err := f.inner.Stat(path)
	f.forgiveProbe(err)
	if !f.note(inputID{"stat", path}, err) || err != nil {
		return m, err
	}
	return source.FileMeta{}, failure("stat", path, f.mode)
}

func (f *faultSource) Statfs(path string) (source.StatfsInfo, error) {
	i, err := f.inner.Statfs(path)
	if !f.note(inputID{"statfs", path}, err) || err != nil {
		return i, err
	}
	return source.StatfsInfo{}, failure("statfs", path, f.mode)
}

func (f *faultSource) Run(ctx context.Context, name string, args ...string) (source.Result, error) {
	res, err := f.inner.Run(ctx, name, args...)
	f.forgiveProbe(err)
	if !f.note(cmdInput(name, args), err) || err != nil {
		return res, err
	}
	switch f.mode {
	case modeDeny:
		return source.Result{ExitCode: 126}, &exec.Error{Name: name, Err: fs.ErrPermission}
	case modeToolAbsent:
		return source.Result{}, &exec.Error{Name: name, Err: exec.ErrNotFound}
	case modeIOError:
		return source.Result{Stderr: []byte("Input/output error\n"), ExitCode: 1}, nil
	case modePartError:
		return source.Result{Stdout: half(res.Stdout), ExitCode: -1}, fmt.Errorf("%s: %w", name, io.ErrUnexpectedEOF)
	case modeTimeout:
		return source.Result{}, fmt.Errorf("%s: %w", name, context.DeadlineExceeded)
	case modeEmpty:
		return source.Result{ExitCode: res.ExitCode}, nil
	case modeTruncated:
		res.Stdout = half(res.Stdout)
		return res, nil
	case modeGarbage:
		return source.Result{Stdout: []byte(ddGarbage), ExitCode: res.ExitCode}, nil
	}
	return source.Result{}, &exec.Error{Name: name, Err: exec.ErrNotFound}
}

var _ source.Source = (*faultSource)(nil)
