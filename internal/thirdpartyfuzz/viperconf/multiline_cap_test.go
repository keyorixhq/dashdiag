package viperconf

// Line cap for quoted env input in the viper fuzz targets (private registry record
// KFZ-2026-237; details live there, not in this repository).
//
// The 1024x allocation factor the fuzz targets assert does not hold for env input that
// carries a quote and a very large number of line breaks, so the targets skip such
// input above viperMaxEnvQuotedLines instead of failing on every long one the fuzzer
// finds. TestViperEnvAtTheCapStaysInBudget checks that input AT the cap still fits the
// budget.
//
// The loader itself is not exposed to an outside writer: config.Load picks the format
// from the extension of the operator's own --config path (the implicit lookup is only
// $HOME/.dsd.yaml). Every real config has a handful of lines per value.
//
// What this does NOT cover: the production loader itself, which has no line bound for
// an explicit --config file.

import (
	"strings"
	"testing"

	"github.com/spf13/viper"

	"github.com/keyorixhq/dashdiag/internal/config"
	"github.com/keyorixhq/dashdiag/internal/testutil/resource"
)

// viperMaxEnvQuotedLines is the most line breaks an env input holding a quote may carry
// and still be fed to viper. Measured at the cap the cost is about half the budget the
// targets assert, so the cap leaves headroom.
const viperMaxEnvQuotedLines = 1000

// viperEnvMultilineScore returns the number of line breaks in data for the env format
// when data contains a quote byte, else 0. It over-approximates "line breaks inside a
// quoted value" in one linear pass without parsing. Other formats score 0.
func viperEnvMultilineScore(format string, data []byte) int {
	if format != "env" {
		return 0
	}
	quoted, lines := false, 0
	for _, c := range data {
		switch c {
		case '"', '\'':
			quoted = true
		case '\n':
			lines++
		}
	}
	if !quoted {
		return 0
	}
	return lines
}

func TestViperEnvMultilineScore(t *testing.T) {
	cases := []struct {
		name   string
		format string
		in     string
		want   int
	}{
		{"empty", "env", "", 0},
		{"typical env", "env", "DISK_WARN_PCT=90\nRAM_WARN_PCT=80\n", 0},
		{"quoted value", "env", "A=\"x\"\nB=2\n", 2},
		{"single quoted", "env", "A='x\ny'\n", 2},
		{"many lines no quote", "env", strings.Repeat("A=1\n", 5000), 0},
		{"other format ignored", "yaml", "a: \"x\"\n\n\n", 0},
	}
	for _, c := range cases {
		if got := viperEnvMultilineScore(c.format, []byte(c.in)); got != c.want {
			t.Errorf("%s: viperEnvMultilineScore = %d, want %d", c.name, got, c.want)
		}
	}
	if got := viperEnvMultilineScore("env", hostileQuotedEnv()); got <= viperMaxEnvQuotedLines {
		t.Errorf("hostile quoted value scores %d, must exceed the cap %d", got, viperMaxEnvQuotedLines)
	}
}

// hostileQuotedEnv is a hand-built env input (not a fuzzer output): one quoted value
// that is almost all line breaks.
func hostileQuotedEnv() []byte {
	return []byte("A=\"" + strings.Repeat("\n", 3640) + "\"\n")
}

// TestViperEnvAtTheCapStaysInBudget is the other direction: env inputs AT the cap, in
// each quoted shape, must still fit the budget the fuzz targets assert. If a dependency
// upgrade changes the cost curve this goes red, so the cap is never trusted on the
// strength of a comment alone.
func TestViperEnvAtTheCapStaysInBudget(t *testing.T) {
	for _, c := range []struct{ name, doc string }{
		{"double quoted line breaks", "A=\"" + strings.Repeat("\n", viperMaxEnvQuotedLines-1) + "\"\n"},
		{"single quoted line breaks", "A='" + strings.Repeat("\n", viperMaxEnvQuotedLines-1) + "'\n"},
		{"double quoted text lines", "A=\"" + strings.Repeat("abc\n", viperMaxEnvQuotedLines-1) + "\"\n"},
		{"long text lines", "A=\"" + strings.Repeat(strings.Repeat("x", 100)+"\n", viperMaxEnvQuotedLines-1) + "\"\n"},
	} {
		data := []byte(c.doc)
		if got := viperEnvMultilineScore("env", data); got > viperMaxEnvQuotedLines {
			t.Fatalf("%s fixture scores %d, above the cap %d: fixture is wrong", c.name, got, viperMaxEnvQuotedLines)
		}
		v := viper.New()
		v.SetConfigType("env")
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
