package source

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os/exec"
	"reflect"
	"sync"
	"syscall"
	"testing"
)

func TestClassifyKeepsClassesApart(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err    error
		want   Class
		leaves bool
	}{
		"absent file":     {&fs.PathError{Op: "open", Path: "/x", Err: fs.ErrNotExist}, ClassAbsent, false},
		"tool missing":    {&exec.Error{Name: "x", Err: exec.ErrNotFound}, ClassAbsent, false},
		"not a directory": {&fs.PathError{Op: "open", Path: "/x", Err: syscall.ENOTDIR}, ClassAbsent, false},
		"unsupported":     {&fs.PathError{Op: "read", Path: "/x", Err: syscall.EINVAL}, ClassUnsupported, false},
		"no device":       {&fs.PathError{Op: "read", Path: "/x", Err: syscall.ENODEV}, ClassUnsupported, false},
		"permission":      {&fs.PathError{Op: "open", Path: "/x", Err: fs.ErrPermission}, ClassPermission, true},
		"timeout":         {fmt.Errorf("read /x: %w", context.DeadlineExceeded), ClassTimeout, true},
		"io error":        {&fs.PathError{Op: "read", Path: "/x", Err: syscall.EIO}, ClassIO, true},
		"cut short":       {&fs.PathError{Op: "read", Path: "/x", Err: io.ErrUnexpectedEOF}, ClassIO, true},
		"exec failed":     {&exec.Error{Name: "x", Err: errors.New("fork/exec: argument list too long")}, ClassExec, true},
		"replay gap":      {fmt.Errorf("%w: ReadFile /x", ErrNotRecorded), ClassGap, true},
	} {
		if got := Classify(tc.err); got != tc.want || got.Leaves() != tc.leaves {
			t.Errorf("%s: Classify = %q (leaves %v), want %q (leaves %v)", name, got, got.Leaves(), tc.want, tc.leaves)
		}
	}
}

// failSource fails every read of a path in errs with that error.
type failSource struct {
	Source
	errs map[string]error
}

func (f failSource) ReadFile(p string) ([]byte, error) {
	if err, ok := f.errs[p]; ok {
		return nil, err
	}
	return f.Source.ReadFile(p)
}

func (f failSource) Run(ctx context.Context, name string, args ...string) (Result, error) {
	if err, ok := f.errs[name]; ok {
		return Result{}, err
	}
	return f.Source.Run(ctx, name, args...)
}

func newFailWatch() Watch {
	b := NewBundle()
	b.PutFile("/ok", []byte("x"))
	return Watch{Inner: failSource{Source: NewReplay(b), errs: map[string]error{
		"/denied": &fs.PathError{Op: "open", Path: "/denied", Err: fs.ErrPermission},
		"/eio":    &fs.PathError{Op: "read", Path: "/eio", Err: syscall.EIO},
		"/absent": &fs.PathError{Op: "open", Path: "/absent", Err: fs.ErrNotExist},
		"slow":    context.DeadlineExceeded,
	}}}
}

func TestWatchRecordsFailuresOnTheRunThatMadeThem(t *testing.T) {
	t.Parallel()
	w := newFailWatch()
	run := Begin()
	_, _ = w.ReadFile("/ok")
	_, _ = w.ReadFile("/denied")
	_, _ = w.ReadFile("/denied") // the same failure twice is one entry
	_, _ = w.ReadFile("/absent")
	_, _ = w.ReadFile("/never-recorded")
	_, _ = w.Run(context.Background(), "slow", "-a")
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // a goroutine the collector started is still its run
		defer wg.Done()
		_, _ = w.ReadFile("/eio")
	}()
	wg.Wait()
	got := run.End()
	want := []Failure{
		{"file /denied", ClassPermission},
		{"file /never-recorded", ClassGap},
		{"cmd slow -a", ClassTimeout},
		{"file /eio", ClassIO},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("failures = %+v\nwant       %+v", got, want)
	}
	_, _ = w.ReadFile("/denied") // after End nothing is recorded on it
	if again := run.End(); len(again) != len(want) {
		t.Fatalf("a read after End was recorded: %+v", again)
	}
}

func TestWatchKeepsConcurrentRunsApart(t *testing.T) {
	t.Parallel()
	w := newFailWatch()
	paths := []string{"/denied", "/eio", "/ok", "/absent"}
	got := make([][]Failure, len(paths))
	var wg sync.WaitGroup
	for i, p := range paths {
		wg.Add(1)
		go func() {
			defer wg.Done()
			run := Begin()
			for range 50 {
				_, _ = w.ReadFile(p)
			}
			got[i] = run.End()
		}()
	}
	wg.Wait()
	want := [][]Failure{{{"file /denied", ClassPermission}}, {{"file /eio", ClassIO}}, nil, nil}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("per-run failures = %+v, want %+v", got, want)
	}
}

func TestResolvedFallbackIsNotAFailure(t *testing.T) {
	t.Parallel()
	w := newFailWatch()
	run := Begin()
	if _, err := w.ReadFile("/denied"); err == nil {
		t.Fatal("want the first source to fail")
	}
	Resolved("file /denied") // the collector got the same data another way
	if got := run.End(); len(got) != 0 {
		t.Fatalf("a resolved input is still a failure: %+v", got)
	}
}

func TestProbesAreNotFailedInputs(t *testing.T) {
	t.Parallel()
	w := Watch{Inner: NewReplay(NewBundle())}
	run := Begin()
	_, _ = StatProbe(w, "/x")
	_, _ = GlobProbe(w, "/x/*")
	_, _ = ReadFileProbe(w, "/x")
	_, _ = RunProbe(context.Background(), w, "systemd-detect-virt")
	if got := run.End(); len(got) != 0 {
		t.Fatalf("a probe was recorded as a failed input: %+v", got)
	}
	if _, ok := Unwrap(Watch{Inner: w}).(*Replay); !ok {
		t.Fatal("Unwrap must reach the Replay under nested Watches")
	}
}

func TestNoRunNoRecord(t *testing.T) {
	t.Parallel()
	_, _ = newFailWatch().ReadFile("/denied") // outside any run: must not panic or leak
}

func TestWatchRecordsACommandThatFailedWithoutAnswer(t *testing.T) {
	for name, tc := range map[string]struct {
		res  Result
		want Class // "" = nothing recorded
	}{
		"failed, only stderr":     {Result{ExitCode: 1, Stderr: []byte("Input/output error\n")}, ClassExec},
		"failed, not permitted":   {Result{ExitCode: 1, Stderr: []byte("dmesg: read kernel buffer failed: Operation not permitted\n")}, ClassPermission},
		"failed, denied":          {Result{ExitCode: 1, Stderr: []byte("/etc/ssh/sshd_config.d/x.conf: Permission denied\n")}, ClassPermission},
		"no match, silent":        {Result{ExitCode: 1}, ""},
		"non-zero with an answer": {Result{ExitCode: 3, Stdout: []byte("inactive\n")}, ""},
		"ok":                      {Result{Stdout: []byte("x\n")}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			w := Watch{Inner: runResult{tc.res}}
			run := Begin()
			res, err := w.Run(context.Background(), "tool", "-a")
			got := run.End()
			if err != nil || res.ExitCode != tc.res.ExitCode {
				t.Fatalf("Watch must pass the result through unchanged, got %+v, %v", res, err)
			}
			want := []Failure{{Input: "cmd tool -a", Class: tc.want}}
			if tc.want == "" {
				want = nil
			}
			if fmt.Sprint(got) != fmt.Sprint(want) {
				t.Fatalf("recorded %v, want %v", got, want)
			}
		})
	}
}

type runResult struct{ res Result }

func (r runResult) ReadFile(string) ([]byte, error)   { return nil, nil }
func (r runResult) Glob(string) ([]string, error)     { return nil, nil }
func (r runResult) ReadDir(string) ([]string, error)  { return nil, nil }
func (r runResult) Readlink(string) (string, error)   { return "", nil }
func (r runResult) Stat(string) (FileMeta, error)     { return FileMeta{}, nil }
func (r runResult) Statfs(string) (StatfsInfo, error) { return StatfsInfo{}, nil }
func (r runResult) Cached(string, func() ([]byte, error)) ([]byte, error) {
	return nil, nil
}
func (r runResult) Run(context.Context, string, ...string) (Result, error) { return r.res, nil }
