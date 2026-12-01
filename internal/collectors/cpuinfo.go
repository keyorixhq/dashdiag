package collectors

import (
	"fmt"
	"strconv"
	"strings"
)

// procCPUInfo holds the fields parsed out of /proc/cpuinfo.
type procCPUInfo struct {
	model       string
	hardware    string // ARM bare-metal "Hardware" field
	implementer string // ARM "CPU implementer"
	part        string // ARM "CPU part" (core ID, e.g. 0xd0c = Neoverse-N1)
	features    string // ARM "Features": space-separated flags, e.g. "fp asimd ... paca pacg mte"
	threads     int
	cores       int
	freqMHz     float64
}

// parseProcCPUInfo parses the contents of /proc/cpuinfo.
//
// Logical-CPU count comes solely from the "processor" lines, which the kernel
// emits one-per-logical-CPU on both x86 and ARM. The "model name" line (x86
// only) is used to capture the model string but must NOT also bump the count —
// x86 has both a "processor" and a "model name" line per CPU, so counting both
// double-counts threads (and halves any load-per-thread figure derived from it).
func parseProcCPUInfo(data string) procCPUInfo {
	var info procCPUInfo
	coresSet := false
	// "cpu cores" is the core count of ONE package. On multi-socket x86 the
	// machine total is the sum over distinct "physical id" values, so track the
	// per-package value and add it once per package.
	curPkg := ""
	pkgCores := map[string]int{}

	for line := range strings.SplitSeq(data, "\n") {
		line = strings.TrimSpace(line)
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)

		switch key {
		case "processor": // one entry per logical CPU on both x86 and ARM
			info.threads++
		case "model name": // x86: capture model only — do NOT count (processor already does)
			if info.model == "" {
				info.model = val
			}
		case "physical id": // x86: package (socket) of the current logical CPU
			curPkg = val
		case "cpu cores": // x86
			if n, err := strconv.Atoi(val); err == nil {
				if !coresSet {
					info.cores = n
					coresSet = true
				}
				if _, seen := pkgCores[curPkg]; !seen {
					pkgCores[curPkg] = n
				}
			}
		case "cpu MHz": // x86
			if info.freqMHz == 0 {
				if f, err := strconv.ParseFloat(val, 64); err == nil {
					info.freqMHz = f
				}
			}
		case "Hardware": // ARM bare-metal: "Raspberry Pi 4 Model B Rev 1.4"
			info.hardware = val
		case "CPU implementer": // ARM
			if info.implementer == "" {
				info.implementer = val
			}
		case "CPU part": // ARM core ID
			if info.part == "" {
				info.part = val
			}
		case "Features": // ARM: space-separated capability flags
			if info.features == "" {
				info.features = val
			}
		}
	}

	if len(pkgCores) > 1 {
		total := 0
		for _, n := range pkgCores {
			total += n
		}
		info.cores = total
	}

	// Inside an LXC container lxcfs trims the "processor" lines to the CPUs the
	// container may use but leaves "cpu cores" at the host's value, which gave
	// "16 cores / 2 threads". Physical cores can never exceed visible logical CPUs.
	if info.threads > 0 && info.cores > info.threads {
		info.cores = info.threads
	}

	// ARM: prefer the Hardware field, else a vendor (+ core) description.
	if info.model == "" {
		info.model = info.hardware
	}
	if info.model == "" && info.implementer != "" {
		info.model = armModelString(info.implementer, info.part)
	}

	return info
}

// armModelString builds a human model string from the ARM implementer (vendor) and
// part (core) codes, e.g. "ARM Neoverse-N1 (aarch64)" or, when the core is unknown,
// "Ampere (aarch64)". ARM /proc/cpuinfo has no "model name" line, so this is the
// best identity available without DMI/SMBIOS (which needs real hardware).
func armModelString(implementer, part string) string {
	vendor := armImplementerName(implementer)
	if core := armPartName(implementer, part); core != "" {
		return fmt.Sprintf("%s %s (aarch64)", vendor, core)
	}
	return fmt.Sprintf("%s (aarch64)", vendor)
}

// armPartName maps an ARM implementer+part to a core name. Part IDs are scoped to
// the implementer, so they are matched per-vendor. Values are the canonical kernel
// IDs (arch/arm64/include/asm/cputype.h); unknown parts return "" (vendor-only).
func armPartName(implementer, part string) string {
	switch strings.ToLower(implementer) {
	case "0x41": // ARM Ltd — Cortex / Neoverse reference cores
		switch strings.ToLower(part) {
		case "0xd03":
			return "Cortex-A53"
		case "0xd05":
			return "Cortex-A55"
		case "0xd07":
			return "Cortex-A57"
		case "0xd08":
			return "Cortex-A72"
		case "0xd0b":
			return "Cortex-A76"
		case "0xd0c":
			return "Neoverse-N1" // Ampere Altra, AWS Graviton2
		case "0xd40":
			return "Neoverse-V1" // AWS Graviton3
		case "0xd49":
			return "Neoverse-N2"
		}
	case "0xc0": // Ampere
		if strings.ToLower(part) == "0xac3" {
			return "AmpereOne"
		}
	}
	return ""
}

// hasFeature reports whether flag appears as an exact whitespace-delimited
// token in features (the /proc/cpuinfo "Features" line) — a substring match
// would false-positive on an unrelated flag name that merely contains flag
// as a substring.
func hasFeature(features, flag string) bool {
	for _, f := range strings.Fields(features) {
		if f == flag {
			return true
		}
	}
	return false
}

// armImplementerName maps an ARM "CPU implementer" hex code to a vendor name.
func armImplementerName(code string) string {
	switch strings.ToLower(code) {
	case "0x41":
		return "ARM"
	case "0x42":
		return "Broadcom"
	case "0x43":
		return "Cavium"
	case "0x44":
		return "DEC"
	case "0x48":
		return "HiSilicon"
	case "0x49":
		return "Infineon"
	case "0x4d":
		return "Motorola/Freescale"
	case "0x4e":
		return "NVIDIA"
	case "0x50":
		return "APM"
	case "0x51":
		return "Qualcomm"
	case "0x53":
		return "Samsung"
	case "0x56":
		return "Marvell"
	case "0x61":
		return "Apple"
	case "0x66":
		return "Faraday"
	case "0x69":
		return "Intel"
	case "0x70":
		return "Phytium"
	case "0xc0":
		return "Ampere"
	default:
		return code
	}
}
