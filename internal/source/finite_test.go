package source

import (
	"math"
	"testing"
)

type finNode struct {
	V    float64
	Next *finNode
}

type finHolder struct {
	A      float32
	M      map[string]float64
	S      []any
	Hidden float64 `json:"-"`
	priv   float64
	N      *finNode
}

func TestFirstNonFinite(t *testing.T) {
	t.Parallel()
	cyc := &finNode{V: 1}
	cyc.Next = cyc
	cases := []struct {
		name string
		in   any
		path string
		bad  bool
	}{
		{"nil", nil, "", false},
		{"finite", &finHolder{A: 1, M: map[string]float64{"a": -2}, S: []any{0.5, "x"}}, "", false},
		{"nan field", &finHolder{A: float32(math.NaN())}, "A", true},
		{"inf in map", &finHolder{M: map[string]float64{"a": math.Inf(-1)}}, "M{}", true},
		{"inf in any slice", &finHolder{S: []any{"x", math.Inf(1)}}, "S[]", true},
		{"nan behind pointer", &finHolder{N: &finNode{V: math.NaN()}}, "N.V", true},
		{"hidden from json", &finHolder{Hidden: math.NaN(), priv: math.NaN()}, "", false},
		{"cycle, finite", cyc, "", false},
		{"bare float", math.NaN(), "", true},
	}
	for _, c := range cases {
		path, bad := FirstNonFinite(c.in)
		if bad != c.bad || path != c.path {
			t.Errorf("%s: got (%q, %v), want (%q, %v)", c.name, path, bad, c.path, c.bad)
		}
	}
}

func TestFirstNonFiniteDepthFailsClosed(t *testing.T) {
	t.Parallel()
	var deep any = 1.0
	for i := 0; i < maxSanitizeDepth+5; i++ {
		deep = []any{deep}
	}
	if _, bad := FirstNonFinite(deep); !bad {
		t.Fatal("a value nested past the limit must fail closed")
	}
}
