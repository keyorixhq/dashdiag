package cmd

// redaction_canary_test.go — the redaction canary oracle (docs/fuzzing/redaction-canary.md).
//
// Unique marker values ("canaries") of the right shape are planted where a
// real host would carry secrets or identifying data; every output that
// promises to hide a data class is rendered and scanned, in every encoding the
// scanner knows, for the markers of that class. Outputs that do not promise a
// class are surveyed, never failed.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/baseline"
	"github.com/keyorixhq/dashdiag/internal/canaryoracle"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/runner"
	"github.com/keyorixhq/dashdiag/internal/share"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// Data classes.
const (
	clsHost   = "hostname"
	clsIP     = "ip"
	clsMAC    = "mac"
	clsSerial = "serial"
	clsUser   = "username-path" // inside a /home/<user> path: promised by share
	clsWho    = "username-bare" // as printed by who(1): no promise anywhere
	clsEmail  = "email"
	clsToken  = "token"
	clsCloud  = "cloud-id"
	clsKube   = "kube-secret-name"
)

var allClasses = []string{clsHost, clsIP, clsMAC, clsSerial, clsUser, clsWho, clsEmail, clsToken, clsCloud, clsKube}

// canaryEntry is one row of the canary table.
type canaryEntry struct {
	Class string
	C     canaryoracle.Canary
}

func canaryDigest(label string, seed uint64) []byte {
	h := sha256.Sum256([]byte(fmt.Sprintf("dd-redact-canary/%s/%d", label, seed)))
	return h[:]
}

// mkCanary builds a canary of the shape a real value of class would have.
// Core is the whole shaped value where the shape has no hex run of its own, so
// the scanner's fragment window still applies.
func mkCanary(class string, seed uint64) canaryoracle.Canary {
	d := canaryDigest(class, seed)
	hx := hex.EncodeToString(d)
	c := canaryoracle.Canary{Label: class, Class: canaryoracle.Secret}
	switch class {
	case clsIP:
		// 128..217: never 127.x (loopback is kept by design, see docs/fuzzing/redaction-canary.md)
		oct := func(i int) int { return 128 + int(d[i])%90 }
		c.Raw = fmt.Sprintf("%d.%d.%d.%d", oct(0), oct(1), oct(2), oct(3))
	case clsMAC:
		c.Raw = fmt.Sprintf("02:%02x:%02x:%02x:%02x:%02x", d[0], d[1], d[2], d[3], d[4])
	case clsHost:
		c.Raw = "cnr-" + hx[:12] + "-node"
	case clsUser:
		c.Raw = "cnru" + hx[:12]
	case clsWho:
		c.Raw = "cnrw" + hx[:12]
	case clsSerial:
		c.Raw = "CNRSN" + strings.ToUpper(hx[:14])
	case clsEmail:
		c.Raw = "cnr" + hx[:12] + "@canary-corp.example.org"
	case clsToken:
		c.Raw = "kxcS-" + hx[:24]
	case clsCloud:
		c.Raw = "i-" + hx[:17]
	case clsKube:
		c.Raw = "cnr-secret-" + hx[:12]
	}
	c.Core = c.Raw
	if class == clsToken {
		c.Core = hx[:24]
	}
	return c
}

func buildCanaryTable(seed uint64, present map[string]bool) []canaryEntry {
	var t []canaryEntry
	for _, cl := range allClasses {
		if present != nil && !present[cl] {
			continue
		}
		t = append(t, canaryEntry{cl, mkCanary(cl, seed)})
	}
	return t
}

func tableRaw(t []canaryEntry, class string) string {
	for _, e := range t {
		if e.Class == class {
			return e.C.Raw
		}
	}
	return "absent-" + class
}

// plantBundle adds canary-bearing records to a golden bundle, the way a real
// host would carry them.
func plantBundle(b *source.Bundle, t []canaryEntry) {
	r := func(c string) string { return tableRaw(t, c) }
	b.Manifest.Host = r(clsHost)
	b.PutFile("/etc/hostname", []byte(strings.ToUpper(r(clsHost))+"\n"))
	b.PutFile("/proc/4242/cmdline", []byte("myapp\x00--api-token="+r(clsToken)+"\x00--port=80\x00"))
	b.PutCmd("ps", []string{"-eo", "args"}, "myapp --api-token="+r(clsToken)+" --port=80\n", 0)
	b.PutCmd("ip", []string{"-4", "addr", "show"}, "    inet "+r(clsIP)+"/24 brd 10.0.0.255 scope global eth9\n", 0)
	b.PutFile("/sys/class/net/eth9/address", []byte(r(clsMAC)+"\n"))
	b.PutCmd("smartctl", []string{"-i", "/dev/sda"}, "Device Model:     CANARY DISK\nSerial Number:    "+r(clsSerial)+"\n", 0)
	b.PutCmd("who", nil, r(clsWho)+" pts/0 2026-01-01 10:00 (console)\n", 0)
	b.PutFile("/etc/aliases", []byte("root: "+r(clsEmail)+"\n"))
	b.PutFile("/run/cloud-init/instance-data.json", []byte(`{"instance-id":"`+r(clsCloud)+`"}`))
	b.PutCmd("kubectl", []string{"get", "secrets"}, "NAME TYPE DATA\n"+r(clsKube)+" Opaque 2\n", 0)
	b.PutFile("/home/"+r(clsUser)+"/.config/app.conf", []byte("x=1\n"))
}

// syntheticShareSource carries canary-bearing text in the fields a share
// renderer prints: insight messages, hints and collector data.
func syntheticShareSource(t *testing.T, tab []canaryEntry) *shareSource {
	return syntheticShareSourceWrap(t, tab, func(_, v string) string { return v })
}

// syntheticShareSourceWrap lets a caller vary how each planted value is
// embedded (punctuation around it, letter case).
func syntheticShareSourceWrap(t *testing.T, tab []canaryEntry, wrap func(class, v string) string) *shareSource {
	t.Helper()
	r := func(c string) string { return wrap(c, tableRaw(tab, c)) }
	lines := []string{
		"node " + r(clsHost) + " reported link " + r(clsMAC),
		"peer " + r(clsIP) + " refused",
		"session " + r(clsWho) + " pts/0",
		"config at /home/" + r(clsUser) + "/.ssh/config",
		"Serial Number: " + r(clsSerial),
		"owner " + r(clsEmail),
		"instance " + r(clsCloud),
		"secret " + r(clsKube) + " Opaque",
		"cmd: myapp --api-token=" + r(clsToken),
	}
	results := []runner.Result{{Name: "synthetic", Data: map[string]any{"lines": lines}}}
	insights := []models.Insight{{Level: "WARN", Check: "synthetic", Message: strings.Join(lines[:5], "; "), Hints: lines[5:]}}
	snap := baseline.BuildSnapshot(results, insights)
	snap.Hostname = tableRaw(tab, clsHost)
	restore := platform.SetIdentity(tableRaw(tab, clsHost), "")
	t.Cleanup(restore)
	return &shareSource{results: results, insights: insights, snap: snap, osLabel: "Linux"}
}

// promised reports whether an output promises to hide class (see the doc).
func promisedShare(class string) bool {
	switch class {
	case clsKube, clsWho:
		return false
	}
	return true
}

func promisedBundle(variant string, class string) bool {
	switch variant {
	case "sanitize":
		return class == clsToken
	case "sanitize+identifiers":
		return class == clsToken || class == clsIP || class == clsMAC || class == clsHost
	}
	return false
}

// canaryOutput is one rendered output and its scan view.
type canaryOutput struct {
	Name     string
	Bytes    [][]byte // views to scan (rendered bytes, decoded blob, ...)
	Promised func(class string) bool
}

type canaryFinding struct {
	Output, Class, Variant string
	Promised               bool
}

// scanOutputs checks every output for every present canary. Hits on promised
// classes are in-claim; the rest are survey entries.
func scanOutputs(outs []canaryOutput, tab []canaryEntry) []canaryFinding {
	var found []canaryFinding
	for _, e := range tab {
		sc := canaryoracle.NewScanner(e.C)
		for _, o := range outs {
			seen := map[string]bool{}
			for _, v := range o.Bytes {
				for _, h := range sc.Scan(o.Name, v) {
					if seen[h.Variant] {
						continue
					}
					seen[h.Variant] = true
					found = append(found, canaryFinding{o.Name, e.Class, h.Variant, o.Promised(e.Class)})
				}
			}
		}
	}
	return found
}

func renderShareViews(t *testing.T, format string, src *shareSource, opts share.RedactOptions) [][]byte {
	t.Helper()
	out, _, err := renderShareArtifact(format, src, opts)
	if err != nil {
		t.Fatalf("render %s: %v", format, err)
	}
	views := [][]byte{[]byte(out)}
	if format == "blob" {
		dec, err := share.Decode(out)
		if err != nil {
			t.Fatalf("decode blob: %v", err)
		}
		views = append(views, dec)
	}
	return views
}

var shareFormatNames = []string{"text", "md", "html", "blob"}

// shareOutputs renders the share surfaces (also the MCP dsd_share body, which
// is renderShareArtifact with default options).
func shareOutputs(t *testing.T, src *shareSource, prefix string) []canaryOutput {
	outs := make([]canaryOutput, 0, len(shareFormatNames))
	for _, f := range shareFormatNames {
		outs = append(outs, canaryOutput{prefix + "share-" + f, renderShareViews(t, f, src, share.RedactOptions{}), promisedShare})
	}
	return outs
}

func goldenBundlePath() string {
	return filepath.Join("..", "fixtures", "replay-fidelity", "debian13-vmware-nonroot.tar.gz")
}

func saveBundleBytes(t *testing.T, b *source.Bundle) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := b.SaveTarballTo(&buf); err != nil {
		t.Fatalf("save: %v", err)
	}
	return buf.Bytes()
}

var canaryBundleVariants = []string{"none", "sanitize", "sanitize+identifiers"}

// canaryGoldenTree, when non-nil, holds the golden bundle already unpacked into the raw
// file layout (staged once per process by FuzzRedactionCanary). Every input then gets its
// own private bundle from source.LoadFiles, which copies every blob, instead of re-reading
// and re-unpacking the tarball; nothing mutable is shared between inputs.
var canaryGoldenTree map[string][]byte

// stageGoldenBundle unpacks the golden tarball into the raw file layout once. It saves
// through dir (the layout is whatever Save writes) and reads the files back into memory.
func stageGoldenBundle(dir string) (map[string][]byte, error) {
	b, err := source.LoadTarball(goldenBundlePath())
	if err != nil {
		return nil, err
	}
	if err := b.Save(dir); err != nil {
		return nil, err
	}
	tree := map[string][]byte{}
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		tree[filepath.ToSlash(rel)] = data
		return nil
	})
	return tree, err
}

func loadGoldenBundle(t testing.TB) *source.Bundle {
	t.Helper()
	var b *source.Bundle
	var err error
	if canaryGoldenTree != nil {
		b, err = source.LoadFiles(canaryGoldenTree)
	} else {
		b, err = source.LoadTarball(goldenBundlePath())
	}
	if err != nil {
		t.Fatalf("golden bundle: %v", err)
	}
	return b
}

// plantedBundleOutputs checks all three bundle variants (the ordinary tests do this).
func plantedBundleOutputs(t *testing.T, tab []canaryEntry) []canaryOutput {
	outs := make([]canaryOutput, 0, len(canaryBundleVariants))
	for _, variant := range canaryBundleVariants {
		outs = append(outs, plantedBundleVariantOutput(t, tab, variant))
	}
	return outs
}

// plantedBundleVariantOutput plants the canaries into a fresh copy of the golden bundle,
// applies the variant's sanitization and returns the packed result with its scan views.
func plantedBundleVariantOutput(t testing.TB, tab []canaryEntry, variant string) canaryOutput {
	t.Helper()
	b := loadGoldenBundle(t)
	plantBundle(b, tab)
	switch variant {
	case "sanitize":
		b.Sanitize(source.SanitizeOptions{})
	case "sanitize+identifiers":
		b.Sanitize(source.SanitizeOptions{Identifiers: true})
	}
	var buf bytes.Buffer
	if err := b.SaveTarballTo(&buf); err != nil {
		t.Fatalf("save: %v", err)
	}
	tgz := buf.Bytes()
	views := [][]byte{tgz}
	zr, _ := gzip.NewReader(bytes.NewReader(tgz))
	if zr != nil {
		tr := tar.NewReader(zr)
		for {
			h, err := tr.Next()
			if err != nil {
				break
			}
			body, _ := io.ReadAll(tr)
			views = append(views, []byte(h.Name+"\x00"+h.Linkname), body)
		}
	}
	return canaryOutput{"bundle-" + variant, views, func(c string) bool { return promisedBundle(variant, c) }}
}

func canarySeed() uint64 {
	if v := os.Getenv("CANARY_SEED"); v != "" {
		var n uint64
		fmt.Sscan(v, &n)
		return n
	}
	return 1
}

func TestRedactionCanary(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("a bundle captured on linux replays faithfully only on linux")
	}
	tab := buildCanaryTable(canarySeed(), nil)
	outs := make([]canaryOutput, 0, 3*len(shareFormatNames)+3)

	syn := syntheticShareSource(t, tab)
	outs = append(outs, shareOutputs(t, syn, "synthetic/")...)
	outs = append(outs, plantedBundleOutputs(t, tab)...)

	// Share from a planted raw bundle on disk (the dsd share --from path).
	b, err := source.LoadTarball(goldenBundlePath())
	if err != nil {
		t.Fatal(err)
	}
	plantBundle(b, tab)
	dir := t.TempDir()
	p := filepath.Join(dir, "planted.tar.gz")
	if err := os.WriteFile(p, saveBundleBytes(t, b), 0o600); err != nil {
		t.Fatal(err)
	}
	bsrc, err := shareFromBundle(p)
	if err != nil {
		t.Fatalf("shareFromBundle: %v", err)
	}
	t.Cleanup(bsrc.restore)
	outs = append(outs, shareOutputs(t, bsrc, "bundle-replay/")...)

	// Control: redaction off must show which classes reach each share output.
	reached := map[string]map[string]bool{}
	for _, f := range shareFormatNames {
		for _, s := range []struct {
			n   string
			src *shareSource
		}{{"synthetic/", syn}, {"bundle-replay/", bsrc}} {
			name := s.n + "share-" + f
			co := canaryOutput{name, renderShareViews(t, f, s.src, share.RedactOptions{Disabled: true}), func(string) bool { return true }}
			reached[name] = map[string]bool{}
			for _, fd := range scanOutputs([]canaryOutput{co}, tab) {
				reached[name][fd.Class] = true
			}
		}
	}

	found := scanOutputs(outs, tab)
	var survey []string
	for _, fd := range found {
		line := fmt.Sprintf("%s|%s|%s|promised=%v", fd.Output, fd.Class, fd.Variant, fd.Promised)
		if fd.Promised {
			t.Errorf("IN-PROMISE survivor: %s", line)
		} else {
			survey = append(survey, line)
		}
	}
	// Unreached promised pairs are vacuous, not passes.
	var vacuous []string
	for name, m := range reached {
		for _, cl := range allClasses {
			if promisedShare(cl) && !m[cl] {
				vacuous = append(vacuous, name+"|"+cl)
			}
		}
	}
	sort.Strings(survey)
	sort.Strings(vacuous)
	if p := os.Getenv("CANARY_SURVEY"); p != "" {
		var sb strings.Builder
		sb.WriteString("# survey (not promised, kept)\n" + strings.Join(survey, "\n") + "\n# vacuous (promised, marker never reached output)\n" + strings.Join(vacuous, "\n") + "\n")
		_ = os.WriteFile(p, []byte(sb.String()), 0o600)
	}
	t.Logf("survey=%d vacuous=%d", len(survey), len(vacuous))
}

func shareRedactDefault() share.RedactOptions { return share.RedactOptions{} }
