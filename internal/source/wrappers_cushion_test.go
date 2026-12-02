package source

import (
	"strings"
	"testing"
)

func TestBundlePutCached_ReplaysSeededValue(t *testing.T) {
	t.Parallel()

	b := NewBundle()
	b.PutCached("lookpath/ss", []byte("/usr/sbin/ss"))

	produce := func() ([]byte, error) {
		t.Error("Replay.Cached must never invoke produce for a seeded key")
		return nil, nil
	}
	got, err := NewReplay(b).Cached("lookpath/ss", produce)
	if err != nil {
		t.Fatalf("Cached: %v", err)
	}
	if string(got) != "/usr/sbin/ss" {
		t.Errorf("Cached = %q, want the seeded value", got)
	}
}

func TestRedactSecretsText_Exported(t *testing.T) {
	t.Parallel()

	in := []byte("user=admin\npassword=hunter2hunter2\n")
	out, n := RedactSecretsText(in)
	if n < 1 {
		t.Fatalf("expected at least one redaction, got %d", n)
	}
	if strings.Contains(string(out), "hunter2hunter2") {
		t.Errorf("secret survived redaction: %q", out)
	}
	if clean, n := RedactSecretsText([]byte("nothing sensitive here\n")); n != 0 || string(clean) != "nothing sensitive here\n" {
		t.Errorf("clean text must pass through untouched, got %q (%d)", clean, n)
	}
}

func TestRedactJSONSecretsCounted_Exported(t *testing.T) {
	t.Parallel()

	out, n, err := RedactJSONSecretsCounted([]byte(`{"user":"admin","password":"hunter2hunter2"}`))
	if err != nil {
		t.Fatalf("RedactJSONSecretsCounted: %v", err)
	}
	if n < 1 || strings.Contains(string(out), "hunter2hunter2") {
		t.Errorf("password must be redacted: n=%d out=%q", n, out)
	}
	if _, _, err := RedactJSONSecretsCounted([]byte("{not json")); err == nil {
		t.Error("malformed JSON must return an error")
	}
}
