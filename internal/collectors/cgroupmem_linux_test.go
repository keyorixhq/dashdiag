//go:build linux

package collectors

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// cgroupFakeSource is a synthetic cgroupfs: files by path, a second memory.stat
// body per path (served from the second read on, so the refault delta is
// known), and glob results per pattern. Anything else is missing.
type cgroupFakeSource struct {
	source.Source
	files  map[string]string
	second map[string]string
	globs  map[string][]string
	reads  map[string]int
}

func (f *cgroupFakeSource) ReadFile(path string) ([]byte, error) {
	f.reads[path]++
	if body, ok := f.second[path]; ok && f.reads[path] > 1 {
		return []byte(body), nil
	}
	if body, ok := f.files[path]; ok {
		return []byte(body), nil
	}
	return nil, os.ErrNotExist
}

func (f *cgroupFakeSource) Glob(pattern string) ([]string, error) { return f.globs[pattern], nil }

// Cached computes, as source.Live does; a Recorder wrapping this source records it.
func (f *cgroupFakeSource) Cached(_ string, produce func() ([]byte, error)) ([]byte, error) {
	return produce()
}

const cgTestDockerID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// newCgroupFixture models a host with: an LXC container out of memory and
// thrashing (the reported facts), one at its limit but full of page cache, one
// without a limit, one far below its limit, one with only memory.max readable,
// a systemd service and a Docker container near their limits.
func newCgroupFixture() *cgroupFakeSource {
	r := cgroupRoot + "/"
	f := &cgroupFakeSource{
		files:  map[string]string{r + "cgroup.controllers": "cpu memory io pids\n"},
		second: map[string]string{},
		globs: map[string][]string{
			r + "lxc/*":                  {r + "lxc/123", r + "lxc/200", r + "lxc/300", r + "lxc/400", r + "lxc/500"},
			r + "system.slice/*.service": {r + "system.slice/app.service"},
			r + "docker/*":               {r + "docker/" + cgTestDockerID},
		},
		reads: map[string]int{},
	}
	group := func(rel, maxB, high, cur, stat, stat2 string) {
		d := r + rel + "/"
		f.files[d+"memory.max"] = maxB + "\n"
		f.files[d+"memory.high"] = high + "\n"
		f.files[d+"memory.current"] = cur + "\n"
		f.files[d+"memory.stat"] = stat
		if stat2 != "" {
			f.second[d+"memory.stat"] = stat2
		}
	}
	group("lxc/123", "4294967296", "4261412864", "4287217664",
		"anon 4164861952\nfile 50532352\nworkingset_refault_anon 1000\nworkingset_refault_file 1482143467\npgmajfault 3564540\n",
		"anon 4164861952\nfile 50532352\nworkingset_refault_anon 1000\nworkingset_refault_file 1482153707\npgmajfault 3564600\n")
	d := r + "lxc/123/"
	f.files[d+"memory.swap.max"] = "536870912\n"
	f.files[d+"memory.swap.current"] = "536801280\n"
	f.files[d+"memory.pressure"] = "some avg10=41.00 avg60=38.00 avg300=30.00 total=1\nfull avg10=11.00 avg60=9.00 avg300=7.00 total=1\n"
	f.files[d+"io.pressure"] = "some avg10=95.00 avg60=92.00 avg300=80.00 total=1\nfull avg10=91.00 avg60=90.00 avg300=78.00 total=1\n"
	f.files[d+"memory.events"] = "low 0\nhigh 13993366\nmax 80369\noom 0\noom_kill 0\n"

	group("lxc/200", "2147483648", "max", "2140000000", "anon 300000000\nfile 1800000000\nworkingset_refault_file 99999999\n", "")
	group("lxc/300", "max", "max", "8000000000", "anon 7000000000\nfile 10000000\n", "")
	group("lxc/400", "4294967296", "max", "400000000", "anon 300000000\nfile 100000000\n", "")
	f.files[r+"lxc/500/memory.max"] = "1073741824\n"
	group("system.slice/app.service", "1073741824", "max", "1070000000", "anon 1050000000\nfile 15000000\n", "")
	group("docker/"+cgTestDockerID, "536870912", "max", "530000000", "anon 520000000\nfile 5000000\n", "")
	return f
}

func withCgroupSource(t *testing.T, s source.Source) {
	t.Helper()
	prev := SetSource(s)
	prevGap := SampleGapOverride
	SampleGapOverride = 20 * time.Millisecond
	t.Cleanup(func() {
		SetSource(prev)
		SampleGapOverride = prevGap
	})
}

func cgGroupByPath(info *models.CgroupMemoryInfo, path string) *models.CgroupMemGroup {
	for i := range info.Groups {
		if info.Groups[i].Path == path {
			return &info.Groups[i]
		}
	}
	return nil
}

// TestSampleCgroupMemory_WalksWorkloadCgroups is the item-1 regression: the
// deep Cgroup check globbed only top-level slices and system.slice/
// machine.slice/docker units, so a Proxmox container (lxc/<id>) at its limit
// was never visited.
func TestSampleCgroupMemory_WalksWorkloadCgroups(t *testing.T) {
	withCgroupSource(t, newCgroupFixture())
	info := sampleCgroupMemory(context.Background())
	if !info.Available {
		t.Fatal("want Available with memory-limited groups present")
	}

	g := cgGroupByPath(info, "lxc/123")
	if g == nil {
		t.Fatalf("lxc/123 not reported: %+v", info.Groups)
	}
	if g.Kind != "lxc" || g.ID != "123" {
		t.Errorf("kind/id = %q/%q, want lxc/123", g.Kind, g.ID)
	}
	if g.LimitBytes != 4261412864 || g.HighBytes != 4261412864 {
		t.Errorf("limit = %d high = %d, want memory.high (the lower) 4261412864", g.LimitBytes, g.HighBytes)
	}
	if g.CurrentBytes != 4287217664 || !g.StatKnown || g.AnonBytes != 4164861952 || g.FileBytes != 50532352 {
		t.Errorf("usage/stat wrong: %+v", g)
	}
	if !g.SwapKnown || g.SwapMaxBytes != 536870912 || g.SwapCurrentBytes != 536801280 {
		t.Errorf("swap wrong: %+v", g)
	}
	if !g.PressureKnown || g.MemFullAvg60 != 9 || g.MemFullAvg10 != 11 || g.IOFullAvg60 != 90 {
		t.Errorf("pressure wrong: %+v", g)
	}
	if !g.RefaultRateKnown || g.RefaultBytesPerSec <= 0 {
		t.Errorf("refault rate not measured over the sample: %+v", g)
	}
	if g.RefaultsTotal != 1482153707+1000 || g.OOMKills != 0 {
		t.Errorf("counters wrong: total=%d oom_kill=%d", g.RefaultsTotal, g.OOMKills)
	}

	if s := cgGroupByPath(info, "system.slice/app.service"); s == nil || s.Kind != "service" || s.ID != "app.service" {
		t.Errorf("service not reported as kind service: %+v", s)
	}
	if dk := cgGroupByPath(info, "docker/"+cgTestDockerID); dk == nil || dk.Kind != "docker" || dk.ID != cgTestDockerID[:12] {
		t.Errorf("docker container not reported with a short id: %+v", dk)
	}
	if pc := cgGroupByPath(info, "lxc/200"); pc == nil || pc.RefaultRateKnown && pc.RefaultBytesPerSec != 0 {
		t.Errorf("page-cache-full lxc/200 must be reported with no refault rate: %+v", pc)
	}
	for _, absent := range []string{"lxc/300", "lxc/400", "lxc/500"} {
		if cgGroupByPath(info, absent) != nil {
			t.Errorf("%s must not be reported (no limit / far below / no usage)", absent)
		}
	}
	for i := 1; i < len(info.Groups); i++ {
		if memFill(info.Groups[i]) > memFill(info.Groups[i-1]) {
			t.Errorf("groups not sorted by fill at %d", i)
		}
	}
}

func TestSampleCgroupMemory_NoFindingInputs(t *testing.T) {
	t.Run("cgroup v1 (no cgroup.controllers)", func(t *testing.T) {
		f := newCgroupFixture()
		delete(f.files, cgroupRoot+"/cgroup.controllers")
		withCgroupSource(t, f)
		if info := sampleCgroupMemory(context.Background()); info.Available || len(info.Groups) != 0 {
			t.Errorf("want unavailable on v1, got %+v", info)
		}
	})
	t.Run("no memory-limited groups", func(t *testing.T) {
		withCgroupSource(t, &cgroupFakeSource{
			files: map[string]string{cgroupRoot + "/cgroup.controllers": "memory\n"},
			globs: map[string][]string{}, reads: map[string]int{},
		})
		if info := sampleCgroupMemory(context.Background()); info.Available {
			t.Errorf("want unavailable with nothing limited, got %+v", info)
		}
	})
	t.Run("unreadable memory.stat and pressure", func(t *testing.T) {
		f := newCgroupFixture()
		d := cgroupRoot + "/lxc/123/"
		delete(f.files, d+"memory.stat")
		delete(f.second, d+"memory.stat")
		delete(f.files, d+"memory.pressure")
		withCgroupSource(t, f)
		g := cgGroupByPath(sampleCgroupMemory(context.Background()), "lxc/123")
		if g == nil || g.StatKnown || g.RefaultRateKnown || g.PressureKnown {
			t.Errorf("missing files must leave the Known flags false: %+v", g)
		}
	})
}

// TestCgroupMemoryCollector_OldBundle: a bundle captured before this collector
// existed has no "cgroupmem/groups" entry; Collect returns the zero value and no
// error, so analysis reports nothing.
func TestCgroupMemoryCollector_OldBundle(t *testing.T) {
	rp := source.NewReplay(source.NewRecorder(source.Live{}).Bundle())
	prev := SetSource(rp)
	defer SetSource(prev)
	out, err := NewCgroupMemoryCollector().Collect(context.Background())
	if err != nil {
		t.Fatalf("old bundle must not error: %v", err)
	}
	info, ok := out.(*models.CgroupMemoryInfo)
	if !ok || info.Available || len(info.Groups) != 0 {
		t.Fatalf("old bundle must give the zero value, got %T %+v", out, out)
	}
}

// TestCgroupMemoryCollector_CaptureReplay: what a capture records is what a
// replay returns, including the measured refault rate.
func TestCgroupMemoryCollector_CaptureReplay(t *testing.T) {
	rec := source.NewRecorder(newCgroupFixture())
	withCgroupSource(t, rec)
	live, err := NewCgroupMemoryCollector().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	SetSource(source.NewReplay(rec.Bundle()))
	replayed, err := NewCgroupMemoryCollector().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	a := cgGroupByPath(live.(*models.CgroupMemoryInfo), "lxc/123")
	b := cgGroupByPath(replayed.(*models.CgroupMemoryInfo), "lxc/123")
	if a == nil || b == nil || *a != *b {
		t.Fatalf("replay differs from capture:\n live   %+v\n replay %+v", a, b)
	}
}

func TestParseCgroupMemStat(t *testing.T) {
	s := parseCgroupMemStat("anon 10\nfile 20\nworkingset_refault 7\nbogus\nfile_mapped x\n")
	if !s.known || s.anon != 10 || s.file != 20 || s.refaults != 7 {
		t.Errorf("pre-5.9 key: %+v", s)
	}
	if s := parseCgroupMemStat("anon 10\n"); s.known {
		t.Errorf("without file the stat is not known: %+v", s)
	}
	if s := parseCgroupMemStat("anon 99999999999999999999\nfile -1\n"); s.known {
		t.Errorf("out-of-range or negative sizes must not be taken: %+v", s)
	}
}

func TestClassifyCgroupMemPath(t *testing.T) {
	cases := []struct{ rel, kind, id string }{
		{"lxc/123", "lxc", "123"},
		{"lxc.payload.web", "lxc", "web"},
		{"qemu.slice/101.scope", "vm", "101"},
		{"machine.slice/machine-qemu\\x2d1\\x2dvm.scope", "vm", "machine-qemu\\x2d1\\x2dvm.scope"},
		{"system.slice/nginx.service", "service", "nginx.service"},
		{"system.slice/docker-" + cgTestDockerID + ".scope", "docker", cgTestDockerID[:12]},
		{"machine.slice/libpod-" + cgTestDockerID + ".scope", "podman", cgTestDockerID[:12]},
		{"docker/" + cgTestDockerID, "docker", cgTestDockerID[:12]},
		{"system.slice/session-1.scope", "other", "session-1.scope"},
	}
	for _, c := range cases {
		if k, id := classifyCgroupMemPath(c.rel); k != c.kind || id != c.id {
			t.Errorf("%s: got %s/%s want %s/%s", c.rel, k, id, c.kind, c.id)
		}
	}
}

func TestReadProcCgroupV2(t *testing.T) {
	withCgroupSource(t, &cgroupFakeSource{files: map[string]string{
		"/proc/42/cgroup": "0::/lxc/123/ns/init.scope\n",
		"/proc/43/cgroup": "12:memory:/user.slice\n1:name=systemd:/user.slice\n",
		"/proc/44/cgroup": "0::/" + strings.Repeat("a", 600) + "\n",
	}, reads: map[string]int{}})
	if got := readProcCgroupV2(42); got != "/lxc/123/ns/init.scope" {
		t.Errorf("v2: %q", got)
	}
	if got := readProcCgroupV2(43); got != "" {
		t.Errorf("v1 must give empty, got %q", got)
	}
	if got := readProcCgroupV2(44); len(got) != 512 {
		t.Errorf("not capped: len %d", len(got))
	}
	if got := readProcCgroupV2(45); got != "" {
		t.Errorf("vanished process must give empty, got %q", got)
	}
}
