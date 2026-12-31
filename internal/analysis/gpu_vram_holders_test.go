package analysis

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// DD-GPU-MISSING-1 item 6: at or above the VRAM thresholds the verdict is
// decided by who holds the memory.

const vramGiB = uint64(1) << 30

// held is a 97%-full MI300X (CRIT by percentage alone) with a holder list.
func held(status string, hs ...models.GPUMemHolder) models.GPUDevice {
	d := mi300x(97)
	d.HoldersStatus, d.Holders = status, hs
	return d
}

func TestGPUVRAMVerdict(t *testing.T) {
	t.Parallel()
	used := mi300x(97).VRAMUsedBytes()
	cases := []struct {
		name  string
		d     models.GPUDevice
		level string
		what  []string
	}{
		{"no list: as before", held(""), "CRIT", []string{"high memory pressure"}},
		{"vLLM holds it", held(models.GPUHoldersComplete,
			models.GPUMemHolder{PID: 4100, Name: "VLLM::EngineCor", Server: "vLLM", Bytes: u64p(used - vramGiB)}),
			"INFO", []string{"held by vLLM", "pid 4100", "reserves memory by design"}},
		{"an unrecognised trainer holds it", held(models.GPUHoldersComplete,
			models.GPUMemHolder{PID: 4200, Name: "trainer", Bytes: u64p(used - vramGiB)}),
			"WARN", []string{"held by trainer (pid 4200,"}},
		{"no owner", held(models.GPUHoldersComplete,
			models.GPUMemHolder{PID: 4200, Name: "trainer", Bytes: u64p(10 * vramGiB)}),
			"WARN", []string{"with no owner"}},
		{"no owner is not claimed from a partial list", held(models.GPUHoldersPartial,
			models.GPUMemHolder{PID: 4100, Name: "vllm", Server: "vLLM", Bytes: u64p(10 * vramGiB)}),
			"WARN", []string{"held by vllm (pid 4100, 10.0 GB)"}},
		{"unreadable", func() models.GPUDevice {
			d := held(models.GPUHoldersUnreadable)
			d.HoldersReason = "dsd runs in a container: host processes are not visible"
			return d
		}(), "INFO", []string{"holder unknown", "container"}},
		{"a server with sizes unknown", held(models.GPUHoldersPartial,
			models.GPUMemHolder{PID: 1, Name: "vllm", Server: "vLLM"}), "INFO", []string{"size unknown"}},
		{"a server beside a larger unknown process", held(models.GPUHoldersComplete,
			models.GPUMemHolder{PID: 1, Name: "vllm", Server: "vLLM", Bytes: u64p(80 * vramGiB)},
			models.GPUMemHolder{PID: 2, Name: "trainer", Bytes: u64p(100 * vramGiB)}),
			"WARN", []string{"trainer (pid 2, 100.0 GB), vllm (pid 1, 80.0 GB)"}},
		{"nothing listed on a desktop", func() models.GPUDevice {
			d := held(models.GPUHoldersPartial)
			d.HoldersReason = "a display is attached: graphics clients are not listed"
			return d
		}(), "WARN", []string{"not held by a listed process", "display"}},
	}
	for _, c := range cases {
		v := GPUVRAMVerdict(c.d)
		if v.Level != c.level {
			t.Errorf("%s: level %q, want %q (%s)", c.name, v.Level, c.level, v.What)
		}
		for _, w := range c.what {
			if !strings.Contains(v.What, w) {
				t.Errorf("%s: %q lacks %q", c.name, v.What, w)
			}
		}
		// One finding, with the "VRAM usage at" marker the correlation reads.
		out := vramInsights(checkGPUDevice(c.d, "GPU 0000:83:00.0", false))
		if len(out) != 1 || out[0].Level != c.level || !strings.Contains(out[0].Message, gpuVRAMMarker) {
			t.Errorf("%s: health findings %+v", c.name, out)
		}
	}
}

// Below the threshold a holder list changes nothing, and an APU is never judged.
func TestGPUVRAMVerdict_BelowThresholdAndAPU(t *testing.T) {
	t.Parallel()
	d := mi300x(50)
	d.HoldersStatus = models.GPUHoldersUnreadable
	if v := GPUVRAMVerdict(d); v.Level != "" {
		t.Errorf("50%%: %+v", v)
	}
	a := held(models.GPUHoldersComplete)
	a.IsAPU = true
	if v := GPUVRAMVerdict(a); v.Level != "" {
		t.Errorf("APU: %+v", v)
	}
}

func TestTopHoldersCapped(t *testing.T) {
	t.Parallel()
	hs := []models.GPUMemHolder{
		{PID: 1, Name: "a", Bytes: u64p(1 * vramGiB)}, {PID: 2, Name: "b", Bytes: u64p(4 * vramGiB)},
		{PID: 3, Name: "c", Bytes: u64p(3 * vramGiB)}, {PID: 4, Name: "d", Bytes: u64p(2 * vramGiB)},
	}
	if got, want := topHolders(hs, 3), "b (pid 2, 4.0 GB), c (pid 3, 3.0 GB), d (pid 4, 2.0 GB), 1 more"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// The collector's temperature bounds (models) are analysis' own.
func TestGPUTempBoundsShared(t *testing.T) {
	t.Parallel()
	if models.GPUTempFloorC != tempFloorC || models.GPUTempCeilC != TempCeilSilicon {
		t.Errorf("models bounds %d..%d, analysis %v..%v", models.GPUTempFloorC, models.GPUTempCeilC, tempFloorC, TempCeilSilicon)
	}
}
