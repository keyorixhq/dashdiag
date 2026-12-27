package source

import (
	"path/filepath"
	"testing"
)

// TestWriteJSONMarshalFailure exercises writeJSON's json.MarshalIndent
// failure path — a value that cannot be marshalled (a bare channel).
func TestWriteJSONMarshalFailure(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "unmarshalable.json")
	err := writeJSON(path, make(chan int))
	if err == nil {
		t.Fatal("writeJSON of an unmarshalable value should fail")
	}
}

// TestWriteJSONWriteFailure exercises writeJSON's os.WriteFile failure path —
// a destination directory that does not exist.
func TestWriteJSONWriteFailure(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "no-such-subdir", "out.json")
	err := writeJSON(path, map[string]string{"a": "b"})
	if err == nil {
		t.Fatal("writeJSON into a nonexistent directory should fail")
	}
}
