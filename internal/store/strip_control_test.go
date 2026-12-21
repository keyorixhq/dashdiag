package store

import "testing"

func TestStripControl_RemovesControlAndBidi(t *testing.T) {
	cases := map[string]string{
		"plain":                   "plain",
		"a\x1b[31mb":              "a[31mb",
		"a\u202eb":                "ab",
		"a\u2066b\u2069c":         "abc",
		"a\u200eb\u200fc\u061cd":  "abcd",
		"\u009bhost":              "host",
		"unicode ünï © 日本語 stays": "unicode ünï © 日本語 stays",
	}
	for in, want := range cases {
		if got := stripControl(in); got != want {
			t.Errorf("stripControl(%q) = %q, want %q", in, got, want)
		}
	}
}
