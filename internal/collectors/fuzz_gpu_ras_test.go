package collectors

import (
	"strings"
	"testing"
)

// FuzzParseRASErrCount fuzzes the amdgpu <block>_err_count parser feeding the
// GPU RAS verdict (DD-AMD-3). Invariants: never panic; ok implies both ue and
// ce lines were present; a de value is returned only when a de line was.
func FuzzParseRASErrCount(f *testing.F) {
	seeds := []string{
		"ue: 0\nce: 0\nde: 0\n",
		"ue: 3\nce: 41\n",
		"Query currently inaccessible\n",
		"ue: 18446744073709551615\nce: 0\n",
		"ue: 18446744073709551616\nce: 0\n",
		"ue: 1\nue: 2\nce: 0\n",
		"ue:-1\nce:0",
		"\x00\x00",
		"",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data string) {
		_, _, de, ok := parseRASErrCount(data)
		if ok && (!strings.Contains(data, "ue") || !strings.Contains(data, "ce")) {
			t.Fatalf("ok without ue/ce lines: %q", data)
		}
		if de != nil && !strings.Contains(data, "de") {
			t.Fatalf("de returned without a de line: %q", data)
		}
	})
}

// FuzzParseRASBadPages fuzzes the gpu_vram_bad_pages line counter.
// Invariants: never panic; a count never exceeds the number of lines.
func FuzzParseRASBadPages(f *testing.F) {
	seeds := []string{
		"",
		"0x00012345 : 0x00001000 : R\n",
		"0x00012345 : 0x00001000 : R\n0x00012346 : 0x00001000 : F\n",
		"0x1 : 0x1 : X\n",
		"garbage",
		"\x00",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data string) {
		n, ok := parseRASBadPages(data)
		if n < 0 || (!ok && n != 0) || n > strings.Count(data, "\n")+1 {
			t.Fatalf("parseRASBadPages(%q) = %d, %v", data, n, ok)
		}
	})
}
