package runner

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type sanitizeData struct {
	Name   string
	Detail []string
	ByKey  map[string]string
}

const hostileText = "x\x1b]0;T\x07y\u202ez\u009bw\r\nline2\tcol"
const cleanText = "x]0;Tyzw\nline2\tcol"

func runOneCollector(t *testing.T, res any, err error) Result {
	t.Helper()
	c := &mockCollector{name: "san", timeout: time.Second, result: res, err: err}
	var out []Result
	for r := range RunAll(context.Background(), []Collector{c}) {
		out = append(out, r)
	}
	if len(out) != 1 {
		t.Fatalf("want 1 result, got %d", len(out))
	}
	return out[0]
}

func TestRunAll_SanitizesCollectorData(t *testing.T) {
	d := &sanitizeData{Name: hostileText, Detail: []string{hostileText}, ByKey: map[string]string{hostileText: hostileText}}
	r := runOneCollector(t, d, nil)
	got := r.Data.(*sanitizeData)
	if got.Name != cleanText || got.Detail[0] != cleanText || got.ByKey[cleanText] != cleanText {
		t.Fatalf("collector data reached the consumer unsanitized: %#v", got)
	}

	// A value result (not a pointer) is sanitized too.
	r = runOneCollector(t, sanitizeData{Name: hostileText}, nil)
	if r.Data.(sanitizeData).Name != cleanText {
		t.Fatalf("value result not sanitized: %#v", r.Data)
	}
}

func TestRunAll_SanitizesErrorTextKeepsChain(t *testing.T) {
	base := fmt.Errorf("read %s: %w", hostileText, context.DeadlineExceeded)
	r := runOneCollector(t, nil, base)
	if r.Err == nil || strings.ContainsAny(r.Err.Error(), "\x1b\x07\r\u202e\u009b") {
		t.Fatalf("error text not sanitized: %q", r.Err)
	}
	if !errors.Is(r.Err, context.DeadlineExceeded) {
		t.Fatal("the error chain must survive sanitizing")
	}
	plain := errors.New("plain failure")
	if r = runOneCollector(t, nil, plain); !errors.Is(r.Err, plain) || r.Err.Error() != "plain failure" {
		t.Fatal("an error with nothing to remove must be passed through untouched")
	}
}

type hostilePanicCollector struct{ mockCollector }

func (hostilePanicCollector) Collect(context.Context) (any, error) { panic("boom " + hostileText) }

func TestRunAll_SanitizesPanicText(t *testing.T) {
	c := &hostilePanicCollector{mockCollector{name: "p", timeout: time.Second}}
	for r := range RunAll(context.Background(), []Collector{c}) {
		if r.Err == nil || strings.ContainsAny(r.Err.Error(), "\x1b\x07\r") {
			t.Fatalf("panic text not sanitized: %q", r.Err)
		}
	}
}

func TestRunAll_UnsanitizableDataIsDroppedNotPassedOn(t *testing.T) {
	type node struct {
		Title string
		Next  *node
	}
	root := &node{Title: hostileText}
	cur := root
	for range 200 {
		cur.Next = &node{Title: hostileText}
		cur = cur.Next
	}
	r := runOneCollector(t, root, nil)
	if r.Data != nil || r.Err == nil {
		t.Fatalf("data that cannot be sanitized must not be delivered: data=%v err=%v", r.Data, r.Err)
	}
}
