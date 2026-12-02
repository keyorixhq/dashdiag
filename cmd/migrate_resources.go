package cmd

import (
	"fmt"
	"math"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

// migrateResources is the capacity of a guest as two captures saw it.
type migrateResources struct {
	VCPUs   int
	MemGB   float64
	RootGB  float64
	Present bool
}

// resourceChangeMinPct is the smallest relative difference worth printing; a
// few percent of RAM is kernel reservation noise, not a resize.
const resourceChangeMinPct = 10.0

// collectMigrateResources pulls vCPU count, RAM and root filesystem size out of the
// replayed collector results. Fields stay zero when a collector produced nothing.
func collectMigrateResources(results []runner.Result) migrateResources {
	var r migrateResources
	for _, res := range results {
		switch v := res.Data.(type) {
		case *models.CPUInfo:
			if v != nil { // collectors can hand back a typed nil on failure
				r.VCPUs, r.Present = v.NumCPU, true
			}
		case *models.MemoryInfo:
			if v != nil {
				r.MemGB, r.Present = v.TotalGB, true
			}
		case *models.DiskInfo:
			if v == nil {
				continue
			}
			for _, fs := range v.Filesystems {
				if fs.Mount == "/" {
					r.RootGB, r.Present = fs.TotalGB, true
				}
			}
		}
	}
	return r
}

// migrateResourceChanges lists the capacity differences between source and
// destination (CPU count, RAM, root filesystem), skipping any figure missing on
// either side and anything within resourceChangeMinPct.
func migrateResourceChanges(src, dst migrateResources) []string {
	var out []string
	if src.VCPUs > 0 && dst.VCPUs > 0 && src.VCPUs != dst.VCPUs {
		out = append(out, fmt.Sprintf("vCPUs: %d → %d", src.VCPUs, dst.VCPUs))
	}
	if line := relChange("RAM", src.MemGB, dst.MemGB); line != "" {
		out = append(out, line)
	}
	if line := relChange("root filesystem", src.RootGB, dst.RootGB); line != "" {
		out = append(out, line)
	}
	return out
}

func relChange(label string, a, b float64) string {
	if a <= 0 || b <= 0 {
		return ""
	}
	if math.Abs(b-a)/a*100 < resourceChangeMinPct {
		return ""
	}
	return fmt.Sprintf("%s: %.1f GB → %.1f GB", label, a, b)
}
