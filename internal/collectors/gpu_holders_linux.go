//go:build linux

package collectors

// gpu_holders_linux.go — which processes hold a card's VRAM.
//
// Read only for a discrete card at or above GPUVRAMWarnPct, so the verdict can
// tell an inference server that reserves its memory by design from an
// unknown holder or memory no process holds. Every read is a probe: a bundle
// recorded before this existed replays with no holder list and no gap.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

const (
	kfdRoot = "/sys/class/kfd/kfd"
	// holderNameMax caps a holder name in runes (comm is 15 bytes; the
	// nvidia-smi fallback is an executable path's basename).
	holderNameMax = 32
)

// holderList is one read of a vendor's holder list for one card.
type holderList struct {
	holders []models.GPUMemHolder
	status  string // models.GPUHolders*
	reason  string
}

// applyGPUHolders fills Holders/HoldersStatus/HoldersReason on every discrete
// card at or above the VRAM WARN threshold.
func applyGPUHolders(ctx context.Context, info *models.GPUInfo) {
	var due []*models.GPUDevice
	for i := range info.Devices {
		d := &info.Devices[i]
		if d.IsAPU || d.PCIAddr == "" || d.VRAMPct() < models.GPUVRAMWarnPct {
			continue
		}
		if d.Vendor == gpuDriverNvidia || d.Vendor == "amd" {
			due = append(due, d)
		}
	}
	if len(due) == 0 {
		return
	}
	if ContainerContextViaSource().InContainer {
		for _, d := range due {
			d.HoldersStatus = models.GPUHoldersUnreadable
			d.HoldersReason = "dsd runs in a container: host processes are not visible"
		}
		return
	}
	src := curSource()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	read := func(d *models.GPUDevice) (holderList, bool) {
		if d.Vendor == gpuDriverNvidia {
			return nvidiaHolders(ctx, src, d)
		}
		return amdHolders(src, d)
	}
	for _, d := range due {
		l, ok := read(d)
		if !ok {
			continue // not recorded in this bundle: leave the card as before
		}
		setHolders(src, d, l)
		if d.HoldersUnownedLarge() {
			// Memory being freed or taken between the size reading and the list
			// looks like "no owner": read the list once more before saying so.
			if l2, ok := read(d); ok {
				setHolders(src, d, l2)
			}
		}
	}
}

// setHolders names the holders and stores the list on d.
func setHolders(src source.Source, d *models.GPUDevice, l holderList) {
	d.Holders, d.HoldersStatus, d.HoldersReason = nil, l.status, l.reason
	for _, h := range l.holders {
		id, err := procIdentityOf(src, h.PID)
		if errors.Is(err, fs.ErrNotExist) {
			continue // exited since the list was read: holds nothing now
		}
		if err == nil {
			h.Name, h.Server = id.Comm, id.Server
		} else if h.Server == "" {
			h.Server = recogniseProc(h.Name, nil)
		}
		if h.Name == "" {
			h.Name = "pid " + strconv.Itoa(h.PID)
		}
		d.Holders = append(d.Holders, h)
	}
	slices.SortStableFunc(d.Holders, func(a, b models.GPUMemHolder) int {
		return cmp.Compare(holderSize(b), holderSize(a))
	})
}

func holderSize(h models.GPUMemHolder) uint64 {
	if h.Bytes == nil {
		return 0
	}
	return *h.Bytes
}

// amdHolders reads /sys/class/kfd: the topology maps a card's PCI address to
// its kfd gpu_id, and proc/<pid>/vram_<gpu_id> is what that process holds.
// ok is false when the bundle never recorded the kfd tree.
func amdHolders(src source.Source, d *models.GPUDevice) (holderList, bool) {
	nodes, err := source.GlobProbe(src, kfdRoot+"/topology/nodes/*")
	if errors.Is(err, source.ErrNotRecorded) {
		return holderList{}, false
	}
	if err != nil || len(nodes) == 0 {
		return holderList{status: models.GPUHoldersUnreadable,
			reason: "no /sys/class/kfd topology (amdgpu compute not loaded)"}, true
	}
	gpuID := ""
	for _, n := range nodes {
		id := probeAttr(src, n+"/gpu_id")
		if id == "" || id == "0" { // a CPU node
			continue
		}
		if kfdNodeAddr(probeAttr(src, n+"/properties")) == d.PCIAddr {
			gpuID = id
			break
		}
	}
	if gpuID == "" {
		return holderList{status: models.GPUHoldersUnreadable,
			reason: "card " + d.PCIAddr + " not found in /sys/class/kfd topology"}, true
	}
	procs, err := source.GlobProbe(src, kfdRoot+"/proc/*")
	if err != nil {
		return holderList{status: models.GPUHoldersUnreadable, reason: "/sys/class/kfd/kfd/proc not readable"}, true
	}
	l := holderList{status: models.GPUHoldersComplete}
	for _, p := range procs {
		pid, err := strconv.Atoi(filepath.Base(p))
		if err != nil || pid <= 0 {
			continue
		}
		b, err := source.ReadFileProbe(src, p+"/vram_"+gpuID)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue // exited, or never used this card
		case err != nil:
			l.status = models.GPUHoldersPartial
			l.reason = "some /sys/class/kfd/kfd/proc entries not readable (run as root)"
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSpace(string(capFileBytes(b))), 10, 64)
		if err != nil {
			l.status = models.GPUHoldersPartial
			continue
		}
		if n == 0 {
			continue
		}
		l.holders = append(l.holders, models.GPUMemHolder{PID: pid, Bytes: &n})
	}
	if amdDisplayAttached(src, d.Index) {
		// Graphics clients hold VRAM through DRM, not kfd, so kfd cannot
		// account for all of it.
		l.status = models.GPUHoldersPartial
		l.reason = "a display is attached: graphics clients are not listed"
	}
	return l, true
}

// kfdNodeAddr returns the PCI address in a kfd node's properties file:
// location_id is (bus<<8)|(device<<3)|function and domain the PCI domain.
func kfdNodeAddr(props string) string {
	var loc, dom int64 = -1, 0
	for _, line := range strings.Split(props, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		v, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil {
			continue
		}
		switch f[0] {
		case "location_id":
			loc = v
		case "domain":
			dom = v
		}
	}
	if loc < 0 || loc > 0xffff || dom < 0 || dom > 0xffffffff {
		return ""
	}
	return fmt.Sprintf("%04x:%02x:%02x.%x", dom, loc>>8, (loc>>3)&0x1f, loc&7)
}

// amdDisplayAttached reports a connected connector on DRM card cardIdx.
func amdDisplayAttached(src source.Source, cardIdx int) bool {
	conns, err := source.GlobProbe(src, fmt.Sprintf("/sys/class/drm/card%d-*", cardIdx))
	if err != nil {
		return false
	}
	for _, c := range conns {
		if probeAttr(src, c+"/status") == "connected" {
			return true
		}
	}
	return false
}

// nvidiaHolders reads nvidia-smi's compute apps for the card. Graphics
// clients are not in that list, so a card driving a display (or one whose
// display state is unknown) gives a partial list.
func nvidiaHolders(ctx context.Context, src source.Source, d *models.GPUDevice) (holderList, bool) {
	res, err := source.RunProbe(ctx, src, "nvidia-smi", "--query-compute-apps=gpu_bus_id,pid,used_memory,name", "--format=csv,noheader,nounits")
	if errors.Is(err, source.ErrNotRecorded) {
		return holderList{}, false
	}
	if err != nil || res.ExitCode != 0 {
		return holderList{status: models.GPUHoldersUnreadable, reason: "nvidia-smi --query-compute-apps failed"}, true
	}
	l := holderList{status: models.GPUHoldersComplete}
	for _, line := range strings.Split(strings.TrimSpace(string(res.Stdout)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.SplitN(line, ",", 4)
		if len(f) != 4 {
			l.status = models.GPUHoldersPartial
			continue
		}
		addr, ok := normalizePCIAddr(f[0])
		if !ok {
			l.status = models.GPUHoldersPartial
			continue
		}
		if addr != d.PCIAddr {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(f[1]))
		if err != nil || pid <= 0 {
			// Container pid namespaces report no pid: the size is still real.
			l.status = models.GPUHoldersPartial
			continue
		}
		h := models.GPUMemHolder{PID: pid, Name: sanitizeHolderName(path.Base(strings.TrimSpace(f[3])))}
		if mib, err := strconv.ParseUint(strings.TrimSpace(f[2]), 10, 64); err == nil {
			b := mib << 20
			h.Bytes = &b
		} else {
			l.status = models.GPUHoldersPartial // [N/A]: MIG, vGPU, no accounting
		}
		l.holders = append(l.holders, h)
	}
	if !nvidiaDisplayInactive(ctx, src, d.Index) {
		l.status = models.GPUHoldersPartial
		l.reason = "a display is attached (or its state is unknown): graphics clients are not listed"
	}
	return l, true
}

// nvidiaDisplayInactive reports display_active "Disabled" for GPU idx.
func nvidiaDisplayInactive(ctx context.Context, src source.Source, idx int) bool {
	res, err := source.RunProbe(ctx, src, "nvidia-smi", "--query-gpu=index,display_active", "--format=csv,noheader")
	if err != nil || res.ExitCode != 0 {
		return false
	}
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		f := strings.Split(line, ",")
		if len(f) == 2 && strings.TrimSpace(f[0]) == strconv.Itoa(idx) {
			return strings.TrimSpace(f[1]) == "Disabled"
		}
	}
	return false
}

// procIdentity is what dsd keeps about a holder process: its comm and the
// inference server it was recognised as. Never the command line.
type procIdentity struct {
	Comm   string `json:"comm"`
	Server string `json:"server,omitempty"`
}

// procIdentityOf identifies pid live (recorded as derived JSON, so a bundle
// never carries argv) or from the bundle.
func procIdentityOf(src source.Source, pid int) (procIdentity, error) {
	var id procIdentity
	b, err := source.CachedProbe(src, "gpu/proc/"+strconv.Itoa(pid), func() ([]byte, error) {
		id, err := identifyProc(os.ReadFile, pid)
		if err != nil {
			return nil, err
		}
		return json.Marshal(id)
	})
	if err != nil {
		return id, err
	}
	err = json.Unmarshal(b, &id)
	return id, err
}

// identifyProc reads /proc/<pid>/{comm,cmdline,status} through read and
// recognises the process, or its nearest recognised ancestor (up to four
// levels: a server's workers are often plain python children). An exited
// pid returns an fs.ErrNotExist error.
func identifyProc(read func(string) ([]byte, error), pid int) (procIdentity, error) {
	comm, err := read(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		return procIdentity{}, err
	}
	id := procIdentity{Comm: sanitizeHolderName(string(comm))}
	for p, depth := pid, 0; p > 1 && depth <= 4; depth++ {
		c := id.Comm
		if p != pid {
			b, err := read(fmt.Sprintf("/proc/%d/comm", p))
			if err != nil {
				break
			}
			c = strings.TrimSpace(string(b))
		}
		cmdline, _ := read(fmt.Sprintf("/proc/%d/cmdline", p))
		if s := recogniseProc(c, strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00")); s != "" {
			id.Server = s
			break
		}
		status, err := read(fmt.Sprintf("/proc/%d/status", p))
		if err != nil {
			break
		}
		p = statusPPid(string(status))
	}
	return id, nil //nolint:nilerr // an unreadable parent ends the walk; what was read so far stands
}

// statusPPid returns the PPid field of /proc/<pid>/status, 0 if absent.
func statusPPid(status string) int {
	for _, line := range strings.Split(status, "\n") {
		if v, ok := strings.CutPrefix(line, "PPid:"); ok {
			n, _ := strconv.Atoi(strings.TrimSpace(v))
			return n
		}
	}
	return 0
}

// Inference servers, by the names their own sources give them (quoted in
// gpu_holders_linux_test.go). Matched against whole argv elements only, so an
// editor or a log tail that names one in an argument is not a server.
var (
	// executable basenames (argv[0], or a Python script run by an interpreter)
	serverExecs = map[string]string{
		"vllm":                     "vLLM",
		"text-generation-launcher": "TGI",
		"text-generation-server":   "TGI",
		"llama-server":             "llama.cpp",
		"ollama":                   "Ollama",
		"tritonserver":             "Triton",
		"trtllm-serve":             "TensorRT-LLM",
		"lmdeploy":                 "LMDeploy",
	}
	// top-level Python packages run with -m
	serverModules = map[string]string{
		"vllm":                   "vLLM",
		"sglang":                 "SGLang",
		"text_generation_server": "TGI",
		"tensorrt_llm":           "TensorRT-LLM",
		"lmdeploy":               "LMDeploy",
	}
	// process titles (setproctitle rewrites argv[0] and comm)
	serverTitles = map[string]string{
		"VLLM::":   "vLLM",
		"sglang::": "SGLang",
	}
	// comm values: the 15-byte kernel truncation of a name above
	serverComms = map[string]string{
		"text-generation": "TGI",
	}
)

// recogniseProc names the inference server a process is, from its comm and
// argv, or returns "".
func recogniseProc(comm string, argv []string) string {
	comm = strings.TrimSpace(comm)
	if s, ok := serverComms[comm]; ok {
		return s
	}
	for prefix, s := range serverTitles {
		if strings.HasPrefix(comm, prefix) || (len(argv) > 0 && strings.HasPrefix(argv[0], prefix)) {
			return s
		}
	}
	if s, ok := serverExecs[comm]; ok {
		return s
	}
	if len(argv) == 0 || argv[0] == "" {
		return ""
	}
	exe := path.Base(argv[0])
	if s, ok := serverExecs[exe]; ok {
		return s
	}
	if !isPythonExe(exe) {
		return ""
	}
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "-m" && i+1 < len(argv):
			mod, _, _ := strings.Cut(argv[i+1], ".")
			return serverModules[mod]
		case strings.HasPrefix(a, "-m") && len(a) > 2:
			mod, _, _ := strings.Cut(a[2:], ".")
			return serverModules[mod]
		case a == "-c":
			return ""
		case strings.HasPrefix(a, "-"):
			continue // interpreter option (-u, -O, -X ...)
		default:
			return serverExecs[path.Base(a)] // the script
		}
	}
	return ""
}

// isPythonExe matches python, python3, python3.12 and the like.
func isPythonExe(exe string) bool {
	rest, ok := strings.CutPrefix(exe, "python")
	return ok && strings.Trim(rest, "0123456789.") == ""
}

// sanitizeHolderName keeps a process name printable and short.
func sanitizeHolderName(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == holderNameMax {
			break
		}
		if !unicode.IsPrint(r) {
			r = '?'
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
