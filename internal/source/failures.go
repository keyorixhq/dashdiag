package source

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"syscall"
)

// Class says why one input could not be read. Only some classes leave a check
// unverified: an absent file or tool is a normal host state (ClassAbsent), and
// so is a kernel interface that refuses the operation (ClassUnsupported).
type Class string

const (
	ClassAbsent      Class = "absent"      // no such file, tool not installed
	ClassUnsupported Class = "unsupported" // EINVAL/ENODEV/ENXIO/EOPNOTSUPP: the interface does not offer it here
	ClassPermission  Class = "permission"  // present but not readable by this user
	ClassTimeout     Class = "timeout"     // the read or the command did not finish in time
	ClassIO          Class = "io"          // any other read error (EIO, cut short, ...)
	ClassExec        Class = "exec"        // the command could not be run for another reason
	ClassGap         Class = "gap"         // replay: the bundle never recorded the input
)

// Leaves reports whether a failure of this class leaves the check that asked
// for the input unverified by default.
func (c Class) Leaves() bool {
	switch c {
	case ClassAbsent, ClassUnsupported, "":
		return false
	}
	return true
}

// Classify places a read or exec error in a Class, by errors.Is only.
func Classify(err error) Class {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrNotRecorded):
		return ClassGap
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled), errors.Is(err, syscall.ETIMEDOUT):
		return ClassTimeout
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, exec.ErrNotFound), errors.Is(err, syscall.ENOTDIR):
		return ClassAbsent
	case errors.Is(err, fs.ErrPermission):
		return ClassPermission
	case errors.Is(err, syscall.EINVAL), errors.Is(err, syscall.ENODEV), errors.Is(err, syscall.ENXIO),
		errors.Is(err, syscall.EOPNOTSUPP), errors.Is(err, syscall.ENOTSUP):
		return ClassUnsupported
	}
	var ee *exec.Error
	if errors.As(err, &ee) {
		return ClassExec
	}
	return ClassIO
}

// Failure is one input a collector run asked for and did not get.
type Failure struct {
	Input string // "file /path", "dir /path", "stat /path", "statfs /path", "link /path" or "cmd name args..."
	Class Class
}

// Run collects the failed inputs of one collector run. Begin one on the
// goroutine that runs the collector; reads made on that goroutine, or on a
// goroutine it started, are recorded on it while it is open.
type Run struct {
	mu       sync.Mutex
	seen     map[Failure]bool
	failures []Failure
	resolved map[string]bool
}

var runs sync.Map // goroutine id -> *Run

// Begin opens a Run for the calling goroutine. Call End on the same goroutine.
func Begin() *Run {
	r := &Run{seen: map[Failure]bool{}, resolved: map[string]bool{}}
	if id, _ := goroutineIDs(); id != 0 {
		runs.Store(id, r)
	}
	return r
}

// End closes the Run for the calling goroutine and returns its failures, in
// the order first seen, without the inputs a later read resolved.
func (r *Run) End() []Failure {
	if id, _ := goroutineIDs(); id != 0 {
		runs.CompareAndDelete(id, r)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Failure
	for _, f := range r.failures {
		if !r.resolved[f.Input] {
			out = append(out, f)
		}
	}
	return out
}

// current is the open Run of the calling goroutine or of the goroutine that
// started it, or nil.
func current() *Run {
	id, parent := goroutineIDs()
	if v, ok := runs.Load(id); ok {
		return v.(*Run) //nolint:forcetypeassert // only *Run is stored
	}
	if v, ok := runs.Load(parent); ok {
		return v.(*Run) //nolint:forcetypeassert // only *Run is stored
	}
	return nil
}

// Resolved tells the open Run that input was read after all (a retry or a
// second source succeeded), so an earlier failure of it is not a gap.
func Resolved(input string) {
	if r := current(); r != nil {
		r.mu.Lock()
		r.resolved[input] = true
		r.mu.Unlock()
	}
}

func note(input string, err error) {
	c := Classify(err)
	if !c.Leaves() {
		return // nil, absent or unsupported: nothing to record (and no traceback taken)
	}
	r := current()
	if r == nil {
		return
	}
	f := Failure{Input: input, Class: c}
	r.mu.Lock()
	if !r.seen[f] {
		r.seen[f] = true
		r.failures = append(r.failures, f)
	}
	r.mu.Unlock()
}

// goroutineIDs returns the id of the calling goroutine and of the goroutine
// that started it (0 when unknown), from the runtime's own traceback header
// ("goroutine N [...]") and trailer ("created by ... in goroutine M"). It is
// called once per collector run and once per failed read, never per read.
func goroutineIDs() (id, parent uint64) {
	buf := make([]byte, 16<<10)
	buf = buf[:runtime.Stack(buf, false)]
	if rest, ok := bytes.CutPrefix(buf, []byte("goroutine ")); ok {
		if i := bytes.IndexByte(rest, ' '); i > 0 {
			id, _ = strconv.ParseUint(string(rest[:i]), 10, 64)
		}
	}
	if i := bytes.LastIndex(buf, []byte(" in goroutine ")); i >= 0 {
		rest := buf[i+len(" in goroutine "):]
		if j := bytes.IndexByte(rest, '\n'); j > 0 {
			parent, _ = strconv.ParseUint(string(rest[:j]), 10, 64)
		}
	}
	return id, parent
}

// Watch is a Source that records each failed read or exec on the open Run of
// the calling goroutine. Cached is passed through unrecorded except for a
// replay gap: a Cached value is often a measurement (a dial, a lookup) whose
// error is the finding itself, not an input that could not be read.
type Watch struct{ Inner Source }

// Unwrap returns the Source under any Watch.
func Unwrap(s Source) Source {
	for {
		w, ok := s.(Watch)
		if !ok {
			return s
		}
		s = w.Inner
	}
}

func (w Watch) ReadFile(path string) ([]byte, error) {
	b, err := w.Inner.ReadFile(path)
	note("file "+path, err)
	return b, err
}

func (w Watch) Glob(pattern string) ([]string, error) {
	m, err := w.Inner.Glob(pattern)
	note("glob "+pattern, err)
	return m, err
}

func (w Watch) ReadDir(dir string) ([]string, error) {
	n, err := w.Inner.ReadDir(dir)
	note("dir "+dir, err)
	return n, err
}

func (w Watch) Readlink(path string) (string, error) {
	t, err := w.Inner.Readlink(path)
	note("link "+path, err)
	return t, err
}

func (w Watch) Stat(path string) (FileMeta, error) {
	m, err := w.Inner.Stat(path)
	note("stat "+path, err)
	return m, err
}

func (w Watch) Statfs(path string) (StatfsInfo, error) {
	s, err := w.Inner.Statfs(path)
	note("statfs "+path, err)
	return s, err
}

func (w Watch) Cached(key string, produce func() ([]byte, error)) ([]byte, error) {
	b, err := w.Inner.Cached(key, produce)
	if errors.Is(err, ErrNotRecorded) {
		note("cached "+key, err)
	}
	return b, err
}

func (w Watch) Run(ctx context.Context, name string, args ...string) (Result, error) {
	res, err := w.Inner.Run(ctx, name, args...)
	noted := err
	if err == nil && CommandFailed(res) {
		noted = errCommandFailed
		if deniedMessage(res.Stderr) {
			noted = fs.ErrPermission // dmesg, sshd -T and friends as a non-root user
		}
	}
	note(CmdInput(name, args), noted)
	return res, err
}

// errCommandFailed is noted (never returned) for a command that ran and failed.
var errCommandFailed = &exec.Error{Name: "command", Err: errors.New("exited non-zero with only an error message")}

// CommandFailed reports whether a command that ran gave no answer: a non-zero
// exit, nothing on stdout and an error message on stderr. Any other non-zero
// exit is data (grep found nothing, systemctl is-active printed "inactive").
func CommandFailed(res Result) bool {
	return res.ExitCode != 0 && len(bytes.TrimSpace(res.Stdout)) == 0 && len(bytes.TrimSpace(res.Stderr)) > 0
}

// deniedMessage reports whether a failed command's stderr is the C library's
// EPERM or EACCES text, so the failure is classed as permission (needs_root).
func deniedMessage(stderr []byte) bool {
	return bytes.Contains(stderr, []byte("Operation not permitted")) || bytes.Contains(stderr, []byte("Permission denied"))
}

// CmdInput is the Failure.Input of a command.
func CmdInput(name string, args []string) string {
	b := []byte("cmd " + name)
	for _, a := range args {
		b = append(b, ' ')
		b = append(b, a...)
	}
	return string(b)
}
