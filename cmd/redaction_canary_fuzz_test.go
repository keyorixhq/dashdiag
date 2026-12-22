package cmd

import (
	"strings"
	"testing"
)

// leakyFooter is the planted defect for the red proof: a renderer that prints
// the raw hostname in a footer after redaction ran.
func leakyFooter(t *testing.T, src *shareSource, tab []canaryEntry) []canaryOutput {
	outs := make([]canaryOutput, 0, len(shareFormatNames))
	for _, f := range shareFormatNames {
		out, _, err := renderShareArtifact(f, src, shareRedactDefault())
		if err != nil {
			t.Fatal(err)
		}
		leaked := out + "\n-- generated on " + tableRaw(tab, clsHost) + "\n"
		outs = append(outs, canaryOutput{"leaky-" + f, [][]byte{[]byte(leaked)}, promisedShare})
	}
	return outs
}

// TestRedactionCanaryRedProof: the oracle must catch a planted raw-hostname
// footer, a planted unsanitized bundle claimed as sanitized, and must stay
// silent on the real renderers (green side is TestRedactionCanary).
func TestRedactionCanaryRedProof(t *testing.T) {
	tab := buildCanaryTable(canarySeed(), nil)
	src := syntheticShareSource(t, tab)
	if fs := scanOutputs(leakyFooter(t, src, tab), tab); len(fs) == 0 {
		t.Fatal("oracle missed the planted hostname footer")
	} else {
		for _, f := range fs {
			if f.Promised && f.Class != clsHost {
				t.Errorf("unexpected finding on leaky renderer: %+v", f)
			}
		}
	}
	// Bundle: the unsanitized variant claimed as promising token and
	// identifier classes must be flagged.
	for _, o := range plantedBundleOutputs(t, tab) {
		if o.Name != "bundle-none" {
			continue
		}
		o.Promised = func(string) bool { return true }
		if len(scanOutputs([]canaryOutput{o}, tab)) < 4 {
			t.Error("oracle missed the unsanitized bundle")
		}
	}
	// Green control on the same inputs.
	if fs := scanOutputs(shareOutputs(t, src, ""), tab); anyPromised(fs) {
		t.Errorf("real renderers flagged: %+v", fs)
	}
}

func anyPromised(fs []canaryFinding) bool {
	for _, f := range fs {
		if f.Promised {
			return true
		}
	}
	return false
}

// FuzzRedactionCanary varies which canaries are present and how each one is
// embedded; any promised class that survives in a share output or a
// sanitized bundle is a failure. Failures name class and variant only.
func FuzzRedactionCanary(f *testing.F) {
	f.Add(uint64(1), uint16(0x1ff), uint8(0))
	f.Add(uint64(2), uint16(0x0ff), uint8(1))
	f.Add(uint64(3), uint16(0x155), uint8(6))
	f.Add(uint64(4), uint16(0x1aa), uint8(7))
	f.Fuzz(func(t *testing.T, seed uint64, mask uint16, enc uint8) {
		present := map[string]bool{}
		for i, cl := range allClasses {
			if mask&(1<<uint(i)) != 0 {
				present[cl] = true
			}
		}
		tab := buildCanaryTable(seed, present)
		if len(tab) == 0 {
			return
		}
		wrap := func(cl, v string) string {
			if cl == clsUser {
				return v // the promise is the /home/<user> path shape; wrapping would change the shape
			}
			if enc&4 != 0 && cl == clsHost {
				v = strings.ToUpper(v)
			}
			switch enc & 3 {
			case 1:
				return "(" + v + ")"
			case 2:
				return "\"" + v + "\""
			case 3:
				return "x=" + v + ","
			}
			return v
		}
		src := syntheticShareSourceWrap(t, tab, wrap)
		outs := shareOutputs(t, src, "fuzz/")
		outs = append(outs, plantedBundleOutputs(t, tab)...)
		for _, fd := range scanOutputs(outs, tab) {
			if fd.Promised {
				t.Errorf("promised class survived: output=%s class=%s variant=%s", fd.Output, fd.Class, fd.Variant)
			}
		}
	})
}

// The first fuzz run flagged an IP canary whose first octet was 127: loopback
// is kept by design, so the premise (an identifying address) was wrong. The
// builder must never produce a loopback or unspecified address.
func TestCanaryIPShapeNeverLoopback(t *testing.T) {
	for seed := uint64(0); seed < 20000; seed++ {
		if strings.HasPrefix(mkCanary(clsIP, seed).Raw, "127.") {
			t.Fatalf("seed %d yields a loopback address", seed)
		}
	}
}
