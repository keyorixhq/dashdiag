package collectors

import (
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// amdgpu RAS counters (drivers/gpu/drm/amd/amdgpu/amdgpu_ras.c):
//
//   - device/ras/<block>_err_count, one file per RAS-enabled block
//     (amdgpu_ras_sysfs_read): "ue: %lu\nce: %lu\n", plus "de: %lu\n" for the
//     UMC block on newer kernels, or "Query currently inaccessible\n" while the
//     driver is not ready. The counts are cumulative since the driver loaded.
//     On an SR-IOV VF only the blocks the host exposes are created.
//   - device/ras/gpu_vram_bad_pages (amdgpu_ras_sysfs_badpages_read): one line
//     "0x%08x : 0x%08x : %1s\n" (pfn : size : R|P|F) per retired VRAM page.
//     The list is kept in the card's EEPROM, so it survives driver reloads.
//
// Every file is read through the probe API: a replay bundle captured before
// this read has none of them, and that is "not read", not a recording gap.
const (
	rasDir             = "/ras"
	rasErrCountSuffix  = "_err_count"
	rasBadPagesFile    = "/gpu_vram_bad_pages"
	maxRASBlocks       = 64
	maxRASErrCountSize = 4 << 10
	maxRASBadPagesSize = 1 << 20
)

// rasBlockName bounds the block names taken from file names.
var rasBlockName = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)

// readAMDRAS reads the RAS counters under devPath. It returns nil when no RAS
// file was read: no ras directory, unreadable files, or no files at all.
func readAMDRAS(src source.Source, devPath string) *models.GPURAS {
	ras := &models.GPURAS{}
	read := false
	files, _ := source.GlobProbe(src, devPath+rasDir+"/*"+rasErrCountSuffix)
	sort.Strings(files)
	for _, f := range files {
		if len(ras.Blocks)+len(ras.Unparsed) >= maxRASBlocks {
			break
		}
		name := path.Base(f)
		block := strings.TrimSuffix(name, rasErrCountSuffix)
		if !rasBlockName.MatchString(block) {
			continue
		}
		b, err := source.ReadFileProbe(src, f)
		if err != nil {
			continue
		}
		read = true
		if len(b) > maxRASErrCountSize {
			ras.Unparsed = append(ras.Unparsed, name)
			continue
		}
		ue, ce, de, ok := parseRASErrCount(string(b))
		if !ok {
			ras.Unparsed = append(ras.Unparsed, name)
			continue
		}
		ras.Blocks = append(ras.Blocks, models.GPURASBlock{Block: block, UE: ue, CE: ce, DE: de})
	}
	if b, err := source.ReadFileProbe(src, devPath+rasDir+rasBadPagesFile); err == nil {
		read = true
		n, ok := 0, false
		if len(b) <= maxRASBadPagesSize {
			n, ok = parseRASBadPages(string(b))
		}
		if ok {
			ras.BadPages = &n
		} else {
			ras.Unparsed = append(ras.Unparsed, path.Base(rasBadPagesFile))
		}
	}
	if !read {
		return nil
	}
	return ras
}

// rasBadPageLine is one gpu_vram_bad_pages line, "0x%08x : 0x%08x : %1s"
// in amdgpu_ras.c (see readAMDRAS for the whole format).
var rasBadPageLine = regexp.MustCompile(`^0x[0-9a-fA-F]{1,16}\s*:\s*0x[0-9a-fA-F]{1,16}\s*:\s*[RPF]$`)

// parseRASErrCount parses a <block>_err_count file. ue and ce are required,
// de is optional; a known key with a bad value, a repeated key or a line with
// no "key: value" shape (e.g. "Query currently inaccessible") is not ok.
// Unknown keys are ignored so a later kernel can add fields.
func parseRASErrCount(data string) (ue, ce uint64, de *uint64, ok bool) {
	var haveUE, haveCE bool
	for _, line := range strings.Split(strings.Trim(data, "\x00 \t\r\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, val, found := strings.Cut(line, ":")
		if !found {
			return 0, 0, nil, false
		}
		key = strings.TrimSpace(key)
		if key != "ue" && key != "ce" && key != "de" {
			continue
		}
		v, err := strconv.ParseUint(strings.TrimSpace(val), 10, 64)
		if err != nil {
			return 0, 0, nil, false
		}
		switch key {
		case "ue":
			if haveUE {
				return 0, 0, nil, false
			}
			ue, haveUE = v, true
		case "ce":
			if haveCE {
				return 0, 0, nil, false
			}
			ce, haveCE = v, true
		case "de":
			if de != nil {
				return 0, 0, nil, false
			}
			de = &v
		}
	}
	if !haveUE || !haveCE {
		return 0, 0, nil, false
	}
	return ue, ce, de, true
}

// parseRASBadPages counts the lines of gpu_vram_bad_pages. An empty file is
// zero pages; any line not in the kernel's "0x… : 0x… : R|P|F" shape makes
// the whole file not ok, so a garbled list is never reported as a count.
func parseRASBadPages(data string) (n int, ok bool) {
	data = strings.Trim(data, "\x00 \t\r\n")
	if data == "" {
		return 0, true
	}
	for _, line := range strings.Split(data, "\n") {
		if !rasBadPageLine.MatchString(strings.TrimSpace(line)) {
			return 0, false
		}
		n++
	}
	return n, true
}
