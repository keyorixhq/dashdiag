package source

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"sync/atomic"
)

// Replay serves reads and execs from a Bundle, re-running real collector code
// against recorded inputs. Any input that was never recorded returns
// ErrNotRecorded — Replay never falls through to the live system.
type Replay struct {
	b    *Bundle
	gaps atomic.Int64
}

// gap counts one refused input (see Gaps) and returns err unchanged.
func (rp *Replay) gap(err error) error {
	rp.gaps.Add(1)
	return err
}

// Gaps is how many reads the bundle could not serve because it never recorded
// them (ErrNotRecorded). dsd replay hands it to runner.GapCount so each
// collector's gaps are told apart from a real finding.
func (rp *Replay) Gaps() int { return int(rp.gaps.Load()) }

// NewReplay returns a Replay backed by b.
func NewReplay(b *Bundle) *Replay { return &Replay{b: b} }

func (rp *Replay) ReadFile(path string) ([]byte, error) { return rp.readFile(path, true) }

// readFile is ReadFile; count says whether a miss is a recording gap.
func (rp *Replay) readFile(path string, count bool) ([]byte, error) {
	rec, ok := rp.b.getFile(path)
	if !ok {
		err := fmt.Errorf("%w: ReadFile %s", ErrNotRecorded, path)
		if count {
			_ = rp.gap(err)
		}
		return nil, err
	}
	if rec.notExist {
		// Replay absence as a real os.ErrNotExist so collector code that checks
		// os.IsNotExist / errors.Is behaves identically to the live run.
		return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
	}
	if rec.permission {
		// Present but unreadable — reconstruct an os.IsPermission-satisfying error
		// so a collector's "present but not readable" branch fires as it did live.
		return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrPermission}
	}
	if rec.errText != "" {
		return nil, errors.New(rec.errText)
	}
	return append([]byte(nil), rec.data...), nil
}

func (rp *Replay) Glob(pattern string) ([]string, error) { return rp.glob(pattern, true) }

// glob is Glob; count says whether a miss is a recording gap.
func (rp *Replay) glob(pattern string, count bool) ([]string, error) {
	m, ok := rp.b.getGlob(pattern)
	if !ok {
		err := fmt.Errorf("%w: Glob %s", ErrNotRecorded, pattern)
		if count {
			_ = rp.gap(err)
		}
		return nil, err
	}
	return append([]string(nil), m...), nil
}

func (rp *Replay) ReadDir(dir string) ([]string, error) {
	n, ok := rp.b.getDir(dir)
	if !ok {
		if rec, bad := rp.b.getDirErr(dir); bad {
			switch {
			case rec.notExist:
				return nil, &fs.PathError{Op: "open", Path: dir, Err: fs.ErrNotExist}
			case rec.permission:
				return nil, &fs.PathError{Op: "open", Path: dir, Err: fs.ErrPermission}
			default:
				return nil, errors.New(rec.errText)
			}
		}
		return nil, rp.gap(fmt.Errorf("%w: ReadDir %s", ErrNotRecorded, dir))
	}
	return append([]string(nil), n...), nil
}

func (rp *Replay) Readlink(path string) (string, error) {
	rec, ok := rp.b.getLink(path)
	if !ok {
		return "", rp.gap(fmt.Errorf("%w: Readlink %s", ErrNotRecorded, path))
	}
	if rec.notExist {
		return "", &fs.PathError{Op: "readlink", Path: path, Err: fs.ErrNotExist}
	}
	if rec.permission {
		return "", &fs.PathError{Op: "readlink", Path: path, Err: fs.ErrPermission}
	}
	if rec.errText != "" {
		return "", errors.New(rec.errText)
	}
	return rec.target, nil
}

func (rp *Replay) Stat(path string) (FileMeta, error) { return rp.stat(path, true) }

// stat is Stat; count says whether a miss is a recording gap. A size probe that
// tolerates the miss (StatProbe) is not one.
func (rp *Replay) stat(path string, count bool) (FileMeta, error) {
	rec, ok := rp.b.getStat(path)
	if !ok {
		err := fmt.Errorf("%w: Stat %s", ErrNotRecorded, path)
		if count {
			_ = rp.gap(err)
		}
		return FileMeta{}, err
	}
	if rec.notExist {
		return FileMeta{}, &fs.PathError{Op: "stat", Path: path, Err: fs.ErrNotExist}
	}
	if rec.permission {
		return FileMeta{}, &fs.PathError{Op: "stat", Path: path, Err: fs.ErrPermission}
	}
	if rec.errText != "" {
		return FileMeta{}, errors.New(rec.errText)
	}
	return rec.meta, nil
}

func (rp *Replay) Statfs(path string) (StatfsInfo, error) {
	rec, ok := rp.b.getStatfs(path)
	if !ok {
		return StatfsInfo{}, rp.gap(fmt.Errorf("%w: Statfs %s", ErrNotRecorded, path))
	}
	if rec.notExist {
		return StatfsInfo{}, &fs.PathError{Op: "statfs", Path: path, Err: fs.ErrNotExist}
	}
	if rec.permission {
		return StatfsInfo{}, &fs.PathError{Op: "statfs", Path: path, Err: fs.ErrPermission}
	}
	if rec.errText != "" {
		return StatfsInfo{}, errors.New(rec.errText)
	}
	return rec.info, nil
}

func (rp *Replay) Cached(key string, _ func() ([]byte, error)) ([]byte, error) {
	return rp.cached(key, true)
}

// cached serves a recorded Cached value; countGap as in run.
func (rp *Replay) cached(key string, countGap bool) ([]byte, error) {
	// Never invokes produce — the recorded bytes are the only source of truth, so
	// no live probe runs on replay.
	rec, ok := rp.b.getFile(cacheKey(key))
	if !ok {
		err := fmt.Errorf("%w: Cached %s", ErrNotRecorded, key)
		if countGap {
			return nil, rp.gap(err)
		}
		return nil, err
	}
	if rec.errText != "" {
		return nil, errors.New(rec.errText)
	}
	return append([]byte(nil), rec.data...), nil
}

func (rp *Replay) Run(ctx context.Context, name string, args ...string) (Result, error) {
	return rp.run(name, args, true)
}

// run serves a recorded command. countGap controls only whether a miss is
// counted as a recording gap; the error returned for a miss is the same.
func (rp *Replay) run(name string, args []string, countGap bool) (Result, error) {
	rec, ok := rp.b.getCmd(name, args)
	if !ok {
		err := fmt.Errorf("%w: Run %s %v", ErrNotRecorded, name, args)
		if countGap {
			return Result{}, rp.gap(err)
		}
		return Result{}, err
	}
	if rec.absent {
		// Reproduce a genuine spawn failure (e.g. tool not installed).
		return rec.res, &exec.Error{Name: name, Err: exec.ErrNotFound}
	}
	return rec.res, nil
}

// RunProbe is src.Run for a best-effort host probe made outside any collector's
// own inputs (platform detection): on a Replay a command the bundle never
// recorded still fails with ErrNotRecorded, but is not counted as a recording
// gap, so a probe issued from inside a collector cannot mark that collector
// "not recorded". On any other source it is src.Run. It does not make the
// probe's answer part of the bundle; it only keeps replay from running it.
func RunProbe(ctx context.Context, src Source, name string, args ...string) (Result, error) {
	src = Unwrap(src) // a probe is never a failed input of its collector
	if rp, ok := src.(*Replay); ok {
		return rp.run(name, args, false)
	}
	return src.Run(ctx, name, args...)
}

// StatProbe is src.Stat for a best-effort probe whose caller tolerates a miss
// (collectors' size hint before a read, which older bundles never recorded): a
// Replay does not count that miss as a recording gap.
func StatProbe(src Source, path string) (FileMeta, error) {
	src = Unwrap(src) // a probe is never a failed input of its collector
	if rp, ok := src.(*Replay); ok {
		return rp.stat(path, false)
	}
	return src.Stat(path)
}

// GlobProbe is src.Glob for a read that bundles captured before it existed
// never recorded (a new or widened sysfs pattern): a Replay does not count the
// miss as a recording gap, so the caller can fall back to what an older
// bundle did record instead of marking its collector "not recorded".
func GlobProbe(src Source, pattern string) ([]string, error) {
	src = Unwrap(src) // a probe is never a failed input of its collector
	if rp, ok := src.(*Replay); ok {
		return rp.glob(pattern, false)
	}
	return src.Glob(pattern)
}

// ReadFileProbe is src.ReadFile with the same gap rule as GlobProbe.
func ReadFileProbe(src Source, path string) ([]byte, error) {
	src = Unwrap(src) // a probe is never a failed input of its collector
	if rp, ok := src.(*Replay); ok {
		return rp.readFile(path, false)
	}
	return src.ReadFile(path)
}

// CachedProbe is src.Cached with the same gap rule as GlobProbe: for a derived
// value that a bundle recorded before the value existed does not have.
func CachedProbe(src Source, key string, produce func() ([]byte, error)) ([]byte, error) {
	src = Unwrap(src) // a probe is never a failed input of its collector
	if rp, ok := src.(*Replay); ok {
		return rp.cached(key, false)
	}
	return src.Cached(key, produce)
}
