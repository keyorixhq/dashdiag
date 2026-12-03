package viperconf

// Nesting cap for the viper fuzz targets (private registry record KFZ-2026-203).
//
// Reading a config back through viper (Unmarshal) costs far more than linear memory in
// the nesting depth of the config: on this host a 1.3 KB input nested 256 deep costs
// about 6 MB, a 5 KB input nested 1024 deep about 384 MB. The 1024x allocation factor the
// fuzz targets assert cannot hold for such input, so the targets skip inputs nested
// deeper than viperMaxNesting instead of failing on every deep one the fuzzer finds.
//
// Depth reaches viper two ways: flow nesting ({a: {a: ...}}), and a key containing dots,
// which viper splits into a path (the committed seed viper-dotted-key-depth-3279 is a
// single env key of 3279 dots).
//
// The loader itself is not exposed to an outside writer: config.Load reads only the
// operator's own --config, or a $HOME/.dsd.yaml that must not be a symlink, not
// group/world writable and at most 1 MiB. Every real config nests a handful of levels.
//
// What this does NOT cover: block-style YAML indentation depth (measured within the
// budget), and the production loader itself, which still has no depth bound.

import (
	"strings"
	"testing"

	"github.com/spf13/viper"

	"github.com/keyorixhq/dashdiag/internal/config"
	"github.com/keyorixhq/dashdiag/internal/testutil/resource"
)

// viperMaxNesting is the deepest input the viper fuzz targets still feed to viper.
// At 64 the measured cost is about 0.1 MB, far under the 1024x + 1 MiB budget.
const viperMaxNesting = 64

// viperNestingScore returns the larger of the deepest flow nesting ({ or [ open at
// once) and the most dots on any single line. Both are over-approximations of the
// path depth viper builds, computed in one linear pass without parsing.
func viperNestingScore(data []byte) int {
	depth, maxDepth, dots, maxDots := 0, 0, 0, 0
	for _, c := range data {
		switch c {
		case '{', '[':
			depth++
			maxDepth = max(maxDepth, depth)
		case '}', ']':
			if depth > 0 {
				depth--
			}
		case '\n':
			dots = 0
		case '.':
			dots++
			maxDots = max(maxDots, dots)
		}
	}
	return max(maxDepth, maxDots)
}

func TestViperNestingScore(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want int
	}{
		{"empty", "", 0},
		{"typical yaml", "thresholds:\n  disk_warn_pct: 80\nservices:\n  - name: s\n    host: h.example.com\n", 2},
		{"flow nesting", strings.Repeat("{a: ", 10) + "1" + strings.Repeat("}", 10), 10},
		{"dotted key", strings.Repeat("a.", 7) + "a=1\n", 7},
		{"dots reset per line", "a.b.c=1\nd.e=2\n", 2},
		{"unbalanced close does not go negative", "}}}[", 1},
	}
	for _, c := range cases {
		if got := viperNestingScore([]byte(c.in)); got != c.want {
			t.Errorf("%s: viperNestingScore = %d, want %d", c.name, got, c.want)
		}
	}
	// the reproducer behind KFZ-2026-203: 3279 dots in one env key
	if got := viperNestingScore([]byte(strings.Repeat(".", 3279))); got <= viperMaxNesting {
		t.Errorf("3279-dot key scores %d, must exceed the cap %d", got, viperMaxNesting)
	}
}

// TestViperAtTheCapStaysInBudget is the other direction: an input AT the cap, in each
// shape that reaches viper's path building, must still fit the budget the fuzz target
// asserts. If a viper upgrade changes the cost curve this is the check that goes red,
// so the cap is never trusted on the strength of a comment alone.
func TestViperAtTheCapStaysInBudget(t *testing.T) {
	flow := strings.Repeat("{a: ", viperMaxNesting) + "1" + strings.Repeat("}", viperMaxNesting)
	dotted := strings.Repeat("a.", viperMaxNesting-1) + "a=1\n"
	for _, c := range []struct{ format, doc string }{
		{"yaml", flow},
		{"json", strings.Repeat(`{"a":`, viperMaxNesting) + "1" + strings.Repeat("}", viperMaxNesting)},
		{"toml", "a = " + strings.Repeat("[", viperMaxNesting) + strings.Repeat("]", viperMaxNesting) + "\n"},
		{"env", dotted},
		{"ini", dotted},
	} {
		data := []byte(c.doc)
		if got := viperNestingScore(data); got > viperMaxNesting {
			t.Fatalf("%s fixture scores %d, above the cap %d: fixture is wrong", c.format, got, viperMaxNesting)
		}
		v := viper.New()
		v.SetConfigType(c.format)
		mirrorDefaults(v)
		var cfg config.Config
		resource.Check(t, len(data), mc1ViperAllocFactor, func() {
			if readConfigBytes(v, data) != nil {
				return
			}
			if v.Unmarshal(&cfg) != nil {
				return
			}
			_ = cfg.Validate()
		})
	}
}
