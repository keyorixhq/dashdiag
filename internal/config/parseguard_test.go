package config

import (
	"errors"
	"strings"
	"testing"
)

func TestGuardParseTurnsPanicIntoError(t *testing.T) {
	for name, step := range map[string]func() error{
		"runtime error": func() error { var s []int; _ = s[len(s)-1]; return nil },
		"string panic":  func() error { panic("boom") },
		"error panic":   func() error { panic(errors.New("boom")) },
	} {
		err := guardParse(step)
		if err == nil || !strings.Contains(err.Error(), "config parser panicked") {
			t.Errorf("%s: guardParse = %v, want a 'config parser panicked' error", name, err)
		}
	}
}

func TestGuardParsePassesResultsThrough(t *testing.T) {
	if err := guardParse(func() error { return nil }); err != nil {
		t.Errorf("nil step: got %v", err)
	}
	want := errors.New("plain failure")
	if err := guardParse(func() error { return want }); !errors.Is(err, want) {
		t.Errorf("error step: got %v, want %v", err, want)
	}
}
