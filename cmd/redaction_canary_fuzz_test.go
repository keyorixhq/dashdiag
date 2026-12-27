package cmd

import (
	"bytes"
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
// sanitized bundle is a failure. Failures name class and variant only. Each
// input checks the share outputs and ONE bundle variant, chosen by enc>>3.
func FuzzRedactionCanary(f *testing.F) {
	f.Add(uint64(1), uint16(0x1ff), uint8(0))
	f.Add(uint64(2), uint16(0x0ff), uint8(1))
	f.Add(uint64(3), uint16(0x155), uint8(6))
	f.Add(uint64(4), uint16(0x1aa), uint8(7))
	// enc>>3 picks the bundle variant (mod 3): the seeds cover all three.
	f.Add(uint64(5), uint16(0x1ff), uint8(1<<3))
	f.Add(uint64(6), uint16(0x1ff), uint8(2<<3))
	// Unpack the golden bundle once for the whole run; each input loads a private copy.
	if tree, err := stageGoldenBundle(f.TempDir()); err == nil {
		canaryGoldenTree = tree
		f.Cleanup(func() { canaryGoldenTree = nil })
	}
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
		// One bundle variant per input (the whole bundle round trip is the expensive part).
		variant := canaryBundleVariants[int(enc>>3)%len(canaryBundleVariants)]
		outs = append(outs, plantedBundleVariantOutput(t, tab, variant))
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

// TestCanaryGoldenStagingMatchesTarball: the per-process staged golden bundle (what the fuzz
// target loads) yields the same planted, packed bundle as loading the tarball fresh, for every
// variant, and the oracle fires on it for a bundle claimed to promise more than it delivers.
func TestCanaryGoldenStagingMatchesTarball(t *testing.T) {
	tab := buildCanaryTable(canarySeed(), nil)
	fresh := map[string]canaryOutput{}
	for _, v := range canaryBundleVariants {
		fresh[v] = plantedBundleVariantOutput(t, tab, v)
	}
	tree, err := stageGoldenBundle(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	canaryGoldenTree = tree
	t.Cleanup(func() { canaryGoldenTree = nil })
	for _, v := range canaryBundleVariants {
		// load twice: the first input must not leak into the second
		for range 2 {
			got := plantedBundleVariantOutput(t, tab, v)
			want := fresh[v]
			if len(got.Bytes) != len(want.Bytes) {
				t.Fatalf("%s: %d views via staged bundle, %d via tarball", v, len(got.Bytes), len(want.Bytes))
			}
			for i := 1; i < len(got.Bytes); i++ { // [0] is the gzip stream, which embeds timestamps
				if !bytes.Equal(got.Bytes[i], want.Bytes[i]) {
					t.Fatalf("%s: view %d differs between staged and fresh golden bundle", v, i)
				}
			}
		}
	}
	// Planted defect through the staged path: an unsanitized bundle claimed as sanitized.
	o := plantedBundleVariantOutput(t, tab, "none")
	o.Promised = func(string) bool { return true }
	if len(scanOutputs([]canaryOutput{o}, tab)) < 4 {
		t.Error("oracle missed the unsanitized bundle loaded from the staged golden bundle")
	}
}
