//go:build linux

package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// The names recogniseProc knows, each as its project's own source spells it
// (fetched 2026-12-31 from the projects' main branches):
//
//	vLLM         pyproject.toml            [project.scripts] vllm = "vllm.entrypoints.cli.main:main"
//	vLLM         vllm/utils/system_utils.py setproctitle.setproctitle(f"{prefix}::{name}")
//	             vllm/envs.py              VLLM_PROCESS_NAME_PREFIX default "VLLM"
//	SGLang       srt/managers/detokenizer_manager.py setproctitle.setproctitle("sglang::detokenizer")
//	TGI          launcher/Cargo.toml       name = "text-generation-launcher"
//	TGI          server/pyproject.toml     text-generation-server = "text_generation_server.cli:app"
//	llama.cpp    tools/server/CMakeLists.txt set(TARGET llama-server) / add_executable
//	Ollama       cmd/cmd.go                Use: "ollama", and the "runner" subcommand
//	Triton       src/CMakeLists.txt        set_property(TARGET main PROPERTY OUTPUT_NAME tritonserver)
//	TensorRT-LLM setup.py                  'trtllm-serve=tensorrt_llm.commands.serve:main'
//	LMDeploy     setup.py                  'lmdeploy = lmdeploy.cli:run'
func TestRecogniseProc(t *testing.T) {
	cases := []struct {
		comm string
		argv []string
		want string
	}{
		// shebang console scripts: the kernel runs the interpreter with the
		// script as argv[1], comm is the script name
		{"vllm", []string{"/usr/bin/python3", "/usr/local/bin/vllm", "serve", "m"}, "vLLM"},
		{"python3", []string{"python3", "-m", "vllm.entrypoints.openai.api_server"}, "vLLM"},
		{"python3", []string{"python3.12", "-u", "-mvllm.entrypoints.openai.api_server"}, "vLLM"},
		{"VLLM::EngineCor", []string{"VLLM::EngineCore"}, "vLLM"},
		{"python3", []string{"VLLM::Worker_TP0"}, "vLLM"},
		{"sglang::detoken", []string{"sglang::detokenizer"}, "SGLang"},
		{"python3", []string{"python3", "-m", "sglang.launch_server", "--model", "m"}, "SGLang"},
		{"text-generation", []string{"text-generation-launcher", "--model-id", "m"}, "TGI"},
		{"text-generation", []string{"/opt/conda/bin/python3", "/opt/conda/bin/text-generation-server", "serve"}, "TGI"},
		{"llama-server", []string{"/usr/local/bin/llama-server", "-m", "x.gguf"}, "llama.cpp"},
		{"ollama", []string{"/usr/local/bin/ollama", "runner", "--model", "x"}, "Ollama"},
		{"tritonserver", []string{"tritonserver", "--model-repository=/models"}, "Triton"},
		{"trtllm-serve", []string{"/usr/bin/python3", "/usr/local/bin/trtllm-serve", "m"}, "TensorRT-LLM"},
		{"python3", []string{"python3", "-m", "tensorrt_llm.commands.serve"}, "TensorRT-LLM"},
		{"lmdeploy", []string{"/usr/bin/python3", "/usr/local/bin/lmdeploy", "serve", "api_server"}, "LMDeploy"},

		// whole argv elements only: naming a server in an argument is not one
		{"vim", []string{"vim", "vllm.log"}, ""},
		{"tail", []string{"tail", "-f", "/var/log/vllm"}, ""},
		{"less", []string{"less", "vllm"}, ""},
		{"python3", []string{"python3", "vllm.log"}, ""},
		{"python3", []string{"python3", "-c", "import vllm"}, ""},
		{"python3", []string{"python3", "train.py", "-m", "vllm"}, ""},
		{"python3", []string{"python3", "-m", "vllmx"}, ""},
		{"trainer", []string{"./trainer", "--epochs", "3"}, ""},
		{"bash", nil, ""},
	}
	for _, c := range cases {
		if got := recogniseProc(c.comm, c.argv); got != c.want {
			t.Errorf("recogniseProc(%q, %q) = %q, want %q", c.comm, c.argv, got, c.want)
		}
	}
}

// fakeProc is a /proc read function over a map; a missing path is ENOENT.
func fakeProc(files map[string]string) func(string) ([]byte, error) {
	return func(p string) ([]byte, error) {
		if s, ok := files[p]; ok {
			return []byte(s), nil
		}
		return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrNotExist}
	}
}

func procFiles(pid, ppid int, comm string, argv ...string) map[string]string {
	return map[string]string{
		fmt.Sprintf("/proc/%d/comm", pid):    comm + "\n",
		fmt.Sprintf("/proc/%d/cmdline", pid): strings.Join(argv, "\x00") + "\x00",
		fmt.Sprintf("/proc/%d/status", pid):  fmt.Sprintf("Name:\t%s\nPPid:\t%d\n", comm, ppid),
	}
}

func merge(ms ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, m := range ms {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

func TestIdentifyProc(t *testing.T) {
	// A plain python worker under `vllm serve`: recognised by its parent,
	// named by its own comm. The parent's argv secret stays out of the result.
	read := fakeProc(merge(
		procFiles(300, 200, "python3", "python3", "-c", "from multiprocessing.spawn import spawn_main"),
		procFiles(200, 1, "vllm", "/usr/bin/python3", "/usr/local/bin/vllm", "serve", "--api-key", "s3cret"),
	))
	id, err := identifyProc(read, 300)
	if err != nil || id != (procIdentity{Comm: "python3", Server: "vLLM"}) {
		t.Errorf("identifyProc(300) = %+v, %v", id, err)
	}
	b, _ := json.Marshal(id)
	if strings.Contains(string(b), "s3cret") || strings.Contains(string(b), "api-key") {
		t.Errorf("identity carries argv: %s", b)
	}

	// Unrecognised all the way up to init.
	read = fakeProc(merge(procFiles(400, 1, "trainer", "./trainer", "--lr", "1e-4")))
	if id, err := identifyProc(read, 400); err != nil || id != (procIdentity{Comm: "trainer"}) {
		t.Errorf("identifyProc(400) = %+v, %v", id, err)
	}

	// Exited: ENOENT, which setHolders drops.
	if _, err := identifyProc(fakeProc(nil), 500); err == nil {
		t.Error("identifyProc of an exited pid = nil error")
	}

	// Depth bound: a recognised ancestor six levels up is not looked for.
	files := procFiles(10, 1, "vllm", "vllm", "serve")
	for p := 11; p <= 16; p++ {
		files = merge(files, procFiles(p, p-1, "sh", "sh"))
	}
	if id, _ := identifyProc(fakeProc(files), 16); id.Server != "" {
		t.Errorf("identifyProc(16) = %+v, want no server past depth 4", id)
	}
}

func TestSanitizeHolderName(t *testing.T) {
	if got := sanitizeHolderName(" a\x1b[31mb\n"); got != "a?[31mb" {
		t.Errorf("got %q", got)
	}
	if got := sanitizeHolderName(strings.Repeat("x", 100)); len(got) != holderNameMax {
		t.Errorf("len = %d, want %d", len(got), holderNameMax)
	}
}

func TestKFDNodeAddr(t *testing.T) {
	// location_id 33536 = 0x8300: bus 0x83, device 0, function 0.
	if got := kfdNodeAddr("cpu_cores_count 0\nlocation_id 33536\ndomain 0\n"); got != "0000:83:00.0" {
		t.Errorf("got %q", got)
	}
	if got := kfdNodeAddr("location_id 4618\ndomain 1\n"); got != "0001:12:01.2" {
		t.Errorf("got %q", got)
	}
	if got := kfdNodeAddr("domain 0\n"); got != "" {
		t.Errorf("no location_id: got %q", got)
	}
}

const kfdGiB = uint64(1) << 30

// seedKFD seeds a kfd tree: node 1 is a CPU, nodes 2.. the cards in addrs
// (gpu_id 1000+i). vram maps pid -> per-card bytes ("" = file absent).
func seedKFD(b *source.Bundle, addrs []string, vram map[int][]uint64) {
	nodes := make([]string, 1, len(addrs)+1)
	nodes[0] = kfdRoot + "/topology/nodes/0"
	b.PutFile(kfdRoot+"/topology/nodes/0/gpu_id", []byte("0\n"))
	for i, a := range addrs {
		n := fmt.Sprintf("%s/topology/nodes/%d", kfdRoot, i+1)
		nodes = append(nodes, n)
		var dom, bus, dev, fn int
		_, _ = fmt.Sscanf(a, "%x:%x:%x.%x", &dom, &bus, &dev, &fn)
		b.PutFile(n+"/gpu_id", []byte(fmt.Sprintf("%d\n", 1000+i)))
		b.PutFile(n+"/properties", []byte(fmt.Sprintf("simd_count 1216\nlocation_id %d\ndomain %d\n", bus<<8|dev<<3|fn, dom)))
	}
	b.PutGlob(kfdRoot+"/topology/nodes/*", nodes)
	procs := make([]string, 0, len(vram))
	for pid, per := range vram {
		p := fmt.Sprintf("%s/proc/%d", kfdRoot, pid)
		procs = append(procs, p)
		for i := range addrs {
			if i < len(per) {
				b.PutFile(fmt.Sprintf("%s/vram_%d", p, 1000+i), []byte(fmt.Sprintf("%d\n", per[i])))
			} else {
				b.PutFileErr(fmt.Sprintf("%s/vram_%d", p, 1000+i), fs.ErrNotExist)
			}
		}
	}
	b.PutGlob(kfdRoot+"/proc/*", procs)
}

func putIdentity(b *source.Bundle, pid int, comm, server string) {
	j, _ := json.Marshal(procIdentity{Comm: comm, Server: server})
	b.PutCached(fmt.Sprintf("gpu/proc/%d", pid), j)
}

func amdCard(idx int, addr string, usedGiB float64) models.GPUDevice {
	return models.GPUDevice{Index: idx, Vendor: "amd", PCIAddr: addr,
		VRAMUsedGB: usedGiB, VRAMTotalGB: 192, VRAMUsedPct: 100 * usedGiB / 192}
}

// Two MI300X with different holders: vLLM on one, an unrecognised trainer on
// the other; a third card below the threshold is not looked at.
func TestApplyGPUHolders_AMDTwoCards(t *testing.T) {
	a0, a1, a2 := "0000:83:00.0", "0000:a3:00.0", "0000:c3:00.0"
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCached("platform/container-context", []byte(`{"InContainer":false}`))
		seedKFD(b, []string{a0, a1, a2}, map[int][]uint64{
			4100: {170 * kfdGiB},
			4200: {0, 175 * kfdGiB},
		})
		putIdentity(b, 4100, "VLLM::EngineCor", "vLLM")
		putIdentity(b, 4200, "trainer", "")
		b.PutGlob("/sys/class/drm/card1-*", nil)
		b.PutGlob("/sys/class/drm/card2-*", nil)
	})
	info := &models.GPUInfo{Devices: []models.GPUDevice{amdCard(1, a0, 175), amdCard(2, a1, 180), amdCard(3, a2, 20)}}
	applyGPUHolders(context.Background(), info)
	d0, d1, d2 := info.Devices[0], info.Devices[1], info.Devices[2]
	if d0.HoldersStatus != models.GPUHoldersComplete || len(d0.Holders) != 1 ||
		d0.Holders[0].PID != 4100 || d0.Holders[0].Server != "vLLM" || *d0.Holders[0].Bytes != 170*kfdGiB {
		t.Errorf("card 0 = %q %+v", d0.HoldersStatus, d0.Holders)
	}
	if d1.HoldersStatus != models.GPUHoldersComplete || len(d1.Holders) != 1 ||
		d1.Holders[0].Name != "trainer" || d1.Holders[0].Server != "" {
		t.Errorf("card 1 = %q %+v", d1.HoldersStatus, d1.Holders)
	}
	if d2.HoldersStatus != "" || d2.Holders != nil {
		t.Errorf("card 2 below the threshold was read: %q %+v", d2.HoldersStatus, d2.Holders)
	}
}

// A display on the card: graphics clients hold VRAM outside kfd, so the list
// is partial and can never say "no owner".
func TestApplyGPUHolders_AMDDisplayPartial(t *testing.T) {
	a0 := "0000:03:00.0"
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCached("platform/container-context", []byte(`{"InContainer":false}`))
		seedKFD(b, []string{a0}, nil)
		b.PutGlob("/sys/class/drm/card0-*", []string{"/sys/class/drm/card0-DP-1"})
		b.PutFile("/sys/class/drm/card0-DP-1/status", []byte("connected\n"))
	})
	d := models.GPUDevice{Index: 0, Vendor: "amd", PCIAddr: a0, VRAMUsedGB: 15, VRAMTotalGB: 16, VRAMUsedPct: 94}
	info := &models.GPUInfo{Devices: []models.GPUDevice{d}}
	applyGPUHolders(context.Background(), info)
	if got := info.Devices[0]; got.HoldersStatus != models.GPUHoldersPartial || got.HoldersUnownedLarge() {
		t.Errorf("status %q reason %q", got.HoldersStatus, got.HoldersReason)
	}
}

func TestApplyGPUHolders_AMDNoKFDUnreadable(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCached("platform/container-context", []byte(`{"InContainer":false}`))
		b.PutGlob(kfdRoot+"/topology/nodes/*", nil)
	})
	info := &models.GPUInfo{Devices: []models.GPUDevice{amdCard(1, "0000:83:00.0", 180)}}
	applyGPUHolders(context.Background(), info)
	if got := info.Devices[0]; got.HoldersStatus != models.GPUHoldersUnreadable || got.HoldersReason == "" {
		t.Errorf("status %q reason %q", got.HoldersStatus, got.HoldersReason)
	}
}

func TestApplyGPUHolders_ContainerUnreadable(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCached("platform/container-context", []byte(`{"InContainer":true}`))
	})
	info := &models.GPUInfo{Devices: []models.GPUDevice{amdCard(1, "0000:83:00.0", 180)}}
	applyGPUHolders(context.Background(), info)
	if got := info.Devices[0]; got.HoldersStatus != models.GPUHoldersUnreadable || !strings.Contains(got.HoldersReason, "container") {
		t.Errorf("status %q reason %q", got.HoldersStatus, got.HoldersReason)
	}
}

// Memory that no listed process holds is read twice before it is reported:
// the bundle answers the same both times, so it stays "no owner".
func TestApplyGPUHolders_AMDNoOwner(t *testing.T) {
	a0 := "0000:83:00.0"
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCached("platform/container-context", []byte(`{"InContainer":false}`))
		seedKFD(b, []string{a0}, map[int][]uint64{4100: {10 * kfdGiB}})
		putIdentity(b, 4100, "trainer", "")
		b.PutGlob("/sys/class/drm/card1-*", nil)
	})
	info := &models.GPUInfo{Devices: []models.GPUDevice{amdCard(1, a0, 180)}}
	applyGPUHolders(context.Background(), info)
	if d := info.Devices[0]; !d.HoldersUnownedLarge() {
		t.Errorf("status %q holders %+v sums %+v, want no owner", d.HoldersStatus, d.Holders, d.HolderSums())
	}
}

func nvCard(idx int, usedMiB, totalMiB int) models.GPUDevice {
	return models.GPUDevice{Index: idx, Vendor: "nvidia", PCIAddr: nvAddr(idx),
		MemUsedMB: usedMiB, MemTotalMB: totalMiB, MemUsedPct: 100 * float64(usedMiB) / float64(totalMiB)}
}

var (
	nvComputeAppsArgs = []string{"--query-compute-apps=gpu_bus_id,pid,used_memory,name", "--format=csv,noheader,nounits"}
	nvDisplayArgs     = []string{"--query-gpu=index,display_active", "--format=csv,noheader"}
)

// Two H100s: vLLM on GPU 0, a trainer on GPU 1 whose size nvidia-smi does not
// report ([N/A]), which makes that list partial.
func TestApplyGPUHolders_NvidiaTwoCards(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCached("platform/container-context", []byte(`{"InContainer":false}`))
		b.PutCmd("nvidia-smi", nvComputeAppsArgs,
			nvBusID(0)+", 5100, 78000, /usr/bin/python3\n"+
				nvBusID(1)+", 5200, [N/A], /opt/train/trainer\n", 0)
		b.PutCmd("nvidia-smi", nvDisplayArgs, "0, Disabled\n1, Disabled\n", 0)
		putIdentity(b, 5100, "vllm", "vLLM")
		// 5200 has no recorded identity: named from nvidia-smi's process name.
	})
	info := &models.GPUInfo{Devices: []models.GPUDevice{nvCard(0, 80000, 81559), nvCard(1, 79000, 81559)}}
	applyGPUHolders(context.Background(), info)
	d0, d1 := info.Devices[0], info.Devices[1]
	if d0.HoldersStatus != models.GPUHoldersComplete || len(d0.Holders) != 1 || d0.Holders[0].Server != "vLLM" ||
		*d0.Holders[0].Bytes != 78000<<20 {
		t.Errorf("GPU0 = %q %+v", d0.HoldersStatus, d0.Holders)
	}
	if d1.HoldersStatus != models.GPUHoldersPartial || len(d1.Holders) != 1 ||
		d1.Holders[0].Name != "trainer" || d1.Holders[0].Bytes != nil {
		t.Errorf("GPU1 = %q %+v", d1.HoldersStatus, d1.Holders)
	}
}

func TestApplyGPUHolders_NvidiaDisplayActivePartial(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCached("platform/container-context", []byte(`{"InContainer":false}`))
		b.PutCmd("nvidia-smi", nvComputeAppsArgs, "", 0)
		b.PutCmd("nvidia-smi", nvDisplayArgs, "0, Enabled\n", 0)
	})
	info := &models.GPUInfo{Devices: []models.GPUDevice{nvCard(0, 23000, 24564)}}
	applyGPUHolders(context.Background(), info)
	if d := info.Devices[0]; d.HoldersStatus != models.GPUHoldersPartial || d.HoldersUnownedLarge() {
		t.Errorf("status %q", d.HoldersStatus)
	}
}

func TestApplyGPUHolders_NvidiaQueryFailsUnreadable(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCached("platform/container-context", []byte(`{"InContainer":false}`))
		b.PutCmd("nvidia-smi", nvComputeAppsArgs, "Failed to initialize NVML\n", 9)
	})
	info := &models.GPUInfo{Devices: []models.GPUDevice{nvCard(0, 80000, 81559)}}
	applyGPUHolders(context.Background(), info)
	if d := info.Devices[0]; d.HoldersStatus != models.GPUHoldersUnreadable {
		t.Errorf("status %q", d.HoldersStatus)
	}
}

// A bundle recorded before holders existed: nothing new, no gap.
func TestApplyGPUHolders_OldBundleNoGap(t *testing.T) {
	b := source.NewBundle()
	b.PutCached("platform/container-context", []byte(`{"InContainer":false}`))
	rp := source.NewReplay(b)
	prev := SetSource(rp)
	t.Cleanup(func() { SetSource(prev) })
	info := &models.GPUInfo{Devices: []models.GPUDevice{amdCard(1, "0000:83:00.0", 180), nvCard(0, 80000, 81559)}}
	applyGPUHolders(context.Background(), info)
	applyNvidiaPowerMax(context.Background(), info)
	for _, d := range info.Devices {
		if d.HoldersStatus != "" || d.Holders != nil || d.TDPMaxW != 0 {
			t.Errorf("%s: status %q holders %+v max %v, want nothing", d.Vendor, d.HoldersStatus, d.Holders, d.TDPMaxW)
		}
	}
	if n := rp.Gaps(); n != 0 {
		t.Errorf("Gaps = %d, want 0", n)
	}
}

// power.max_limit fills TDPMaxW and settles the flags: at a 700 W cap that is
// the maximum, cool, the card is at its limit but not throttled; at a 500 W
// cap below it, it is.
func TestApplyNvidiaPowerMax(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("nvidia-smi", []string{"--query-gpu=index,power.max_limit", "--format=csv,noheader,nounits"},
			"0, 700.00\n1, 700.00\n2, [N/A]\n", 0)
	})
	mk := func(idx int, limit float64) models.GPUDevice {
		d := models.GPUDevice{Index: idx, Vendor: "nvidia", TempC: 60, TDPLimitW: limit, TDPCurrentW: limit - 2}
		d.SettlePower()
		return d
	}
	info := &models.GPUInfo{Devices: []models.GPUDevice{mk(0, 700), mk(1, 500), mk(2, 300)}}
	applyNvidiaPowerMax(context.Background(), info)
	d0, d1, d2 := info.Devices[0], info.Devices[1], info.Devices[2]
	if d0.TDPMaxW != 700 || !d0.AtPowerLimit || d0.Throttling {
		t.Errorf("GPU0 max %v at %v throttling %v, want 700 true false", d0.TDPMaxW, d0.AtPowerLimit, d0.Throttling)
	}
	if d1.TDPMaxW != 700 || !d1.AtPowerLimit || !d1.Throttling || !d1.PowerCapBelowMax() {
		t.Errorf("GPU1 max %v at %v throttling %v", d1.TDPMaxW, d1.AtPowerLimit, d1.Throttling)
	}
	if d2.TDPMaxW != 0 || !d2.Throttling {
		t.Errorf("GPU2 [N/A]: max %v throttling %v, want 0 true", d2.TDPMaxW, d2.Throttling)
	}
}
