package config

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func writeDepthConfig(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func flowNest(depth int) string {
	return strings.Repeat("{a: ", depth) + "1" + strings.Repeat("}", depth)
}

func jsonNest(depth int) string {
	return strings.Repeat(`{"a":`, depth) + "1" + strings.Repeat("}", depth)
}

func dottedKey(depth int) string { return strings.TrimSuffix(strings.Repeat("a.", depth), ".") }

// The limit is exact in every file type and for every way of writing a deep path.
func TestLoadRefusesDeepSettings(t *testing.T) {
	shapes := []struct {
		name, file string
		body       func(depth int) string
	}{
		{"yaml maps", "c.yaml", flowNest},
		{"yaml dotted key", "c.yaml", func(d int) string { return dottedKey(d) + ": 1\n" }},
		{"yaml dotted key inside a map", "c.yaml", func(d int) string { return "x: {" + dottedKey(d-1) + ": 1}\n" }},
		{"yaml non-string key", "c.yaml", func(d int) string { return "x: {1: " + flowNest(d-2) + "}\n" }},
		{"yaml lists", "c.yaml", func(d int) string {
			return "x: " + strings.Repeat("[", d-1) + strings.Repeat("]", d-1) + "\n"
		}},
		{"json maps", "c.json", jsonNest},
		{"toml dotted key", "c.toml", func(d int) string { return dottedKey(d) + " = 1\n" }},
		{"env dotted key", "c.env", func(d int) string { return dottedKey(d) + "=1\n" }},
	}
	for _, s := range shapes {
		t.Run(s.name, func(t *testing.T) {
			if _, err := Load(writeDepthConfig(t, s.file, s.body(maxKeyDepth))); err != nil {
				t.Errorf("depth %d: %v, want accepted", maxKeyDepth, err)
			}
			cfg, err := Load(writeDepthConfig(t, s.file, s.body(maxKeyDepth+1)))
			if err == nil || !strings.Contains(err.Error(), "nested deeper than") {
				t.Fatalf("depth %d: err = %v, want a depth error", maxKeyDepth+1, err)
			}
			// Same contract as any unparseable config: defaults plus an error.
			if !reflect.DeepEqual(cfg, Default()) {
				t.Errorf("depth %d: config is not the defaults", maxKeyDepth+1)
			}
		})
	}
}

// A few KB holding one very deep path must be refused cheaply.
func TestLoadDeepPathAllocationIsBounded(t *testing.T) {
	const ceiling = 8 << 20
	for name, body := range map[string]string{
		"dotted key": "0:\n ? " + dottedKey(7000) + "\n",
		"maps":       flowNest(2000),
	} {
		p := writeDepthConfig(t, "c.yaml", body)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, err := Load(p)
		runtime.ReadMemStats(&after)
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
		got := after.TotalAlloc - before.TotalAlloc
		t.Logf("%s: %d B config allocated %d B", name, len(body), got)
		if got > ceiling {
			t.Errorf("%s: want <= %d", name, ceiling)
		}
	}
}
