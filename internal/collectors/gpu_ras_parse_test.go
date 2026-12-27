package collectors

import "testing"

// DD-AMD-3 item 1: the RAS parsers accept exactly the kernel's format and
// reject anything else, so a garbled file is never reported as a count.

func TestParseRASErrCount(t *testing.T) {
	tests := []struct {
		name   string
		data   string
		ue, ce uint64
		de     int64 // -1: no de line
		ok     bool
	}{
		{"umc with de", "ue: 3\nce: 41\nde: 2\n", 3, 41, 2, true},
		{"block without de", "ue: 0\nce: 5\n", 0, 5, -1, true},
		{"all zero", "ue: 0\nce: 0\nde: 0\n", 0, 0, 0, true},
		{"trailing NULs and CRLF", "ue: 1\r\nce: 2\r\n\x00\x00", 1, 2, -1, true},
		{"unknown key ignored", "ue: 1\nce: 2\npoison: 7\n", 1, 2, -1, true},
		{"query inaccessible", "Query currently inaccessible\n", 0, 0, -1, false},
		{"missing ce", "ue: 1\n", 0, 0, -1, false},
		{"bad value", "ue: lots\nce: 0\n", 0, 0, -1, false},
		{"negative", "ue: -1\nce: 0\n", 0, 0, -1, false},
		{"overflow", "ue: 18446744073709551616\nce: 0\n", 0, 0, -1, false},
		{"duplicate ue", "ue: 1\nue: 2\nce: 0\n", 0, 0, -1, false},
		{"duplicate de", "ue: 0\nce: 0\nde: 1\nde: 1\n", 0, 0, -1, false},
		{"empty", "", 0, 0, -1, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ue, ce, de, ok := parseRASErrCount(tt.data)
			if ok != tt.ok {
				t.Fatalf("ok = %v, want %v", ok, tt.ok)
			}
			if !ok {
				return
			}
			if ue != tt.ue || ce != tt.ce {
				t.Errorf("ue/ce = %d/%d, want %d/%d", ue, ce, tt.ue, tt.ce)
			}
			switch {
			case tt.de < 0 && de != nil:
				t.Errorf("de = %d, want none", *de)
			case tt.de >= 0 && (de == nil || *de != uint64(tt.de)):
				t.Errorf("de = %v, want %d", de, tt.de)
			}
		})
	}
}

func TestParseRASBadPages(t *testing.T) {
	tests := []struct {
		name string
		data string
		n    int
		ok   bool
	}{
		{"empty list", "", 0, true},
		{"NUL only", "\x00", 0, true},
		{"one reserved", "0x00012345 : 0x00001000 : R\n", 1, true},
		{"three flags", "0x1 : 0x1000 : R\n0x2 : 0x1000 : P\n0x3 : 0x1000 : F\n", 3, true},
		{"unknown flag", "0x1 : 0x1000 : X\n", 0, false},
		{"garbled line", "0x1 : 0x1000 : R\nnot a page\n", 0, false},
		{"hex too long", "0x11111111111111111 : 0x1 : R\n", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n, ok := parseRASBadPages(tt.data)
			if n != tt.n || ok != tt.ok {
				t.Errorf("parseRASBadPages(%q) = %d, %v; want %d, %v", tt.data, n, ok, tt.n, tt.ok)
			}
		})
	}
}
